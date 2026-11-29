"""UOL Mail (IMAP/SMTP) client with modified UTF-7 support, safe header/HTML parsing, and read-only defaults."""

from __future__ import annotations

import base64
import email
import email.policy
import email.utils
import imaplib
import os
import quopri
import re
import smtplib
import ssl
import threading
import time
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import date, datetime
from email.message import EmailMessage, Message
from html.parser import HTMLParser
from typing import Any, Callable, Iterator, Optional, TypeVar

from security import MAX_BODY_CHARS, MAX_INLINE_ATTACHMENT_BYTES, truncate_untrusted_text

DEFAULT_IMAP_HOST = "imap.uol.com.br"
DEFAULT_IMAP_PORT = 993
DEFAULT_SMTP_HOST = "smtps.uol.com.br"
DEFAULT_SMTP_PORT = 465
DEFAULT_TIMEOUT_SECONDS = 30
FALLBACK_SCAN_LIMIT = 200
SNIPPET_FETCH_BYTES = 2048
MAX_SNIPPET_CHARS = 240
FOLDER_CACHE_TTL_SECONDS = 30.0
IMAP_RETRY_DELAY_SECONDS = 0.35

_T = TypeVar("_T")
_TRANSIENT_IMAP_ERRORS = (imaplib.IMAP4.abort, ConnectionError, TimeoutError, OSError, ssl.SSLError)

_IMAP_MONTHS = (
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)
_UID_RE = re.compile(r"^[0-9]+$")
_LIST_RE = re.compile(
    r'^\((?P<flags>[^)]*)\)\s+(?P<delim>"(?:\\.|[^"\\])*"|NIL)\s+(?P<name>.+)$'
)
_STATUS_COUNT_RE = re.compile(r"\b(MESSAGES|RECENT|UNSEEN|UIDNEXT|UIDVALIDITY)\s+(\d+)\b", re.IGNORECASE)
_FLAGS_RE = re.compile(rb"FLAGS\s+\(([^)]*)\)")
_UID_FETCH_RE = re.compile(rb"\bUID\s+(\d+)\b")
_SIZE_RE = re.compile(rb"\bRFC822\.SIZE\s+(\d+)\b")


@dataclass(frozen=True)
class MailConfig:
    imap_host: str
    imap_port: int
    smtp_host: str
    smtp_port: int
    username: str
    password: str
    timeout: int = DEFAULT_TIMEOUT_SECONDS

    @classmethod
    def from_env(cls) -> "MailConfig":
        username = os.environ.get("UOL_MAIL_USERNAME", "").strip()
        password = os.environ.get("UOL_MAIL_PASSWORD", "")
        if not username or not password:
            raise RuntimeError(
                "UOL_MAIL_USERNAME and UOL_MAIL_PASSWORD environment variables are required"
            )
        imap_host = os.environ.get("UOL_MAIL_IMAP_HOST", DEFAULT_IMAP_HOST).strip() or DEFAULT_IMAP_HOST
        imap_port = int(os.environ.get("UOL_MAIL_IMAP_PORT", str(DEFAULT_IMAP_PORT)))
        smtp_host = os.environ.get("UOL_MAIL_SMTP_HOST", DEFAULT_SMTP_HOST).strip() or DEFAULT_SMTP_HOST
        smtp_port = int(os.environ.get("UOL_MAIL_SMTP_PORT", str(DEFAULT_SMTP_PORT)))
        timeout = int(os.environ.get("UOL_MAIL_TIMEOUT_SECONDS", str(DEFAULT_TIMEOUT_SECONDS)))
        return cls(
            imap_host=imap_host,
            imap_port=imap_port,
            smtp_host=smtp_host,
            smtp_port=smtp_port,
            username=username,
            password=password,
            timeout=timeout,
        )


def decode_mutf7(raw: str) -> str:
    """Decode IMAP modified UTF-7 (RFC 3501 section 5.1.3) to str."""
    out: list[str] = []
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch != "&":
            out.append(ch)
            i += 1
            continue
        end = raw.find("-", i + 1)
        if end == -1:
            out.append(raw[i:])
            break
        if end == i + 1:
            out.append("&")
        else:
            b64_part = raw[i + 1 : end].replace(",", "/")
            pad = (-len(b64_part)) % 4
            try:
                decoded = base64.b64decode(b64_part + ("=" * pad)).decode("utf-16-be")
                out.append(decoded)
            except Exception:
                out.append(raw[i : end + 1])
        i = end + 1
    return "".join(out)


def encode_mutf7(text: str) -> str:
    """Encode str to IMAP modified UTF-7 (RFC 3501 section 5.1.3)."""
    out: list[str] = []
    buf: list[str] = []

    def flush() -> None:
        if not buf:
            return
        raw = "".join(buf).encode("utf-16-be")
        b64 = base64.b64encode(raw).decode("ascii").rstrip("=").replace("/", ",")
        out.append(f"&{b64}-")
        buf.clear()

    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            flush()
            out.append("&-" if ch == "&" else ch)
        else:
            buf.append(ch)
    flush()
    return "".join(out)


def _quote_imap_mailbox(name: str) -> str:
    if "\r" in name or "\n" in name:
        raise ValueError("Folder name must not contain line breaks")
    escaped = name.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _strip_accents(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", value)
    return "".join(ch for ch in normalized if not unicodedata.combining(ch)).casefold()


def _parse_iso_date(value: str, field_name: str) -> date:
    cleaned = value.strip()
    if len(cleaned) >= 10:
        cleaned = cleaned[:10]
    try:
        return date.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(f"{field_name} must be an ISO-8601 date like YYYY-MM-DD") from exc


def _format_imap_date(d: date) -> str:
    return f"{d.day:02d}-{_IMAP_MONTHS[d.month - 1]}-{d.year:04d}"


def _validate_uid(uid: str) -> str:
    cleaned = str(uid).strip()
    if not _UID_RE.fullmatch(cleaned):
        raise ValueError("uid must be a numeric IMAP message UID")
    return cleaned


def _sanitize_header_value(value: str, field_name: str) -> str:
    if "\r" in value or "\n" in value:
        raise ValueError(f"{field_name} must not contain line breaks")
    return value.strip()


def _safe_header(msg: Message, name: str) -> str:
    value = msg.get(name)
    if value is None:
        return ""
    return str(value).strip()


def _parse_date_iso(raw_date: str) -> Optional[str]:
    if not raw_date:
        return None
    try:
        dt = email.utils.parsedate_to_datetime(raw_date)
        return dt.isoformat()
    except Exception:
        return raw_date


class _HTMLToTextParser(HTMLParser):
    _SKIP_TAGS = frozenset({"script", "style", "head", "noscript", "template"})
    _BLOCK_TAGS = frozenset(
        {"p", "div", "br", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "blockquote", "section"}
    )

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._parts: list[str] = []
        self._link_href: Optional[str] = None
        self._link_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0:
            return
        if t in self._BLOCK_TAGS:
            self._parts.append("\n")
        if t == "a":
            href = dict(attrs).get("href")
            if href and href.strip().lower().startswith(("http://", "https://")):
                self._link_href = href.strip()
                self._link_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in self._SKIP_TAGS:
            self._skip_depth = max(0, self._skip_depth - 1)
            return
        if self._skip_depth > 0:
            return
        if t == "a" and self._link_href is not None:
            label = "".join(self._link_text).strip()
            href = self._link_href
            if href and href not in label and len(href) <= 400:
                self._parts.append(f" ({href})")
            self._link_href = None
            self._link_text = []
        if t in self._BLOCK_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth > 0:
            return
        self._parts.append(data)
        if self._link_href is not None:
            self._link_text.append(data)

    def text(self) -> str:
        raw = "".join(self._parts)
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        collapsed: list[str] = []
        blank_run = 0
        for line in lines:
            if not line:
                blank_run += 1
                if blank_run <= 1 and collapsed:
                    collapsed.append("")
            else:
                blank_run = 0
                collapsed.append(line)
        return "\n".join(collapsed).strip()


def html_to_text(raw_html: str) -> str:
    parser = _HTMLToTextParser()
    parser.feed(raw_html)
    parser.close()
    return parser.text()


def _extract_snippet_from_partial_body(raw_partial: bytes, max_chars: int = MAX_SNIPPET_CHARS) -> str:
    """Convert a bounded BODY.PEEK[TEXT]<0.N> preview into readable plain text."""
    if not raw_partial:
        return ""
    text = raw_partial.decode("utf-8", errors="replace")
    # If multipart preamble/headers appear at the start of BODY[TEXT], strip MIME boundary headers.
    lines = text.splitlines()
    cleaned_lines: list[str] = []
    in_part_headers = False
    encoding = ""
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("--") and len(stripped) >= 6:
            in_part_headers = True
            encoding = ""
            continue
        if in_part_headers:
            if not stripped:
                in_part_headers = False
                continue
            low = stripped.lower()
            if low.startswith("content-transfer-encoding:"):
                encoding = low.split(":", 1)[1].strip()
            continue
        cleaned_lines.append(line)
    body = "\n".join(cleaned_lines).strip()
    if not body:
        return ""
    if encoding == "base64":
        compact = re.sub(r"\s+", "", body)
        usable = compact[: (len(compact) // 4) * 4]
        if usable:
            try:
                body = base64.b64decode(usable, validate=False).decode("utf-8", errors="replace")
            except Exception:
                return ""
    elif encoding == "quoted-printable" or "=\n" in body or "=3D" in body or "=C3=" in body:
        try:
            body = quopri.decodestring(body.encode("latin-1", errors="ignore")).decode(
                "utf-8", errors="replace"
            )
        except Exception:
            pass
    if "<html" in body.lower() or "<body" in body.lower() or "<div" in body.lower() or "<p" in body.lower() or "<table" in body.lower():
        body = html_to_text(body)
    body = re.sub(r"\s+", " ", body).strip()
    if len(body) > max_chars:
        return body[: max_chars - 1].rstrip() + "…"
    return body


def _decode_part_text(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    charset = part.get_content_charset() or "utf-8"
    for candidate in (charset, "utf-8", "cp1252", "latin-1"):
        try:
            return payload.decode(candidate, errors="replace")
        except LookupError:
            continue
    return payload.decode("utf-8", errors="replace")


def _extract_attachments(msg: Message) -> list[tuple[dict[str, Any], bytes]]:
    results: list[tuple[dict[str, Any], bytes]] = []
    if not msg.is_multipart():
        disposition = (msg.get_content_disposition() or "").lower()
        filename = msg.get_filename()
        if disposition == "attachment" or filename:
            raw = msg.get_payload(decode=True) or b""
            results.append(
                (
                    {
                        "attachment_index": 0,
                        "filename": str(filename) if filename else "attachment",
                        "content_type": msg.get_content_type(),
                        "size_bytes": len(raw),
                        "content_id": _safe_header(msg, "Content-ID") or None,
                    },
                    raw,
                )
            )
        return results

    idx = 0
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        content_type = part.get_content_type()
        is_body_text = (
            content_type in {"text/plain", "text/html"}
            and disposition != "attachment"
            and not filename
        )
        if is_body_text:
            continue
        if disposition in {"attachment", "inline"} or filename:
            raw = part.get_payload(decode=True) or b""
            results.append(
                (
                    {
                        "attachment_index": idx,
                        "filename": str(filename) if filename else f"part-{idx}",
                        "content_type": content_type,
                        "size_bytes": len(raw),
                        "content_id": _safe_header(part, "Content-ID") or None,
                    },
                    raw,
                )
            )
            idx += 1
    return results


def parse_email_message(
    raw_bytes: bytes,
    uid: str,
    folder: str,
    flags: list[str],
    include_raw_html: bool = False,
    max_body_chars: int = MAX_BODY_CHARS,
) -> dict[str, Any]:
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    plain_parts: list[str] = []
    html_parts: list[str] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disposition = (part.get_content_disposition() or "").lower()
            if disposition == "attachment":
                continue
            ctype = part.get_content_type()
            if ctype == "text/plain" and not part.get_filename():
                plain_parts.append(_decode_part_text(part))
            elif ctype == "text/html" and not part.get_filename():
                html_parts.append(_decode_part_text(part))
    else:
        ctype = msg.get_content_type()
        if ctype == "text/html":
            html_parts.append(_decode_part_text(msg))
        elif ctype.startswith("text/"):
            plain_parts.append(_decode_part_text(msg))

    plain_text = "\n\n".join(p.strip() for p in plain_parts if p.strip()).strip()
    raw_html = "\n\n".join(h.strip() for h in html_parts if h.strip()).strip()
    body_source = "text/plain"
    if plain_text:
        body_text = plain_text
    elif raw_html:
        body_text = html_to_text(raw_html)
        body_source = "text/html"
    else:
        body_text = ""
        body_source = "none"

    attachments = [meta for meta, _ in _extract_attachments(msg)]
    raw_date = _safe_header(msg, "Date")
    payload: dict[str, Any] = {
        "uid": uid,
        "folder": folder,
        "message_id": _safe_header(msg, "Message-ID") or None,
        "in_reply_to": _safe_header(msg, "In-Reply-To") or None,
        "date": _parse_date_iso(raw_date),
        "from": _safe_header(msg, "From"),
        "to": _safe_header(msg, "To"),
        "cc": _safe_header(msg, "Cc") or None,
        "reply_to": _safe_header(msg, "Reply-To") or None,
        "subject": _safe_header(msg, "Subject"),
        "flags": flags,
        "unread": "\\Seen" not in flags,
        "body_source": body_source,
        "body": truncate_untrusted_text(body_text, max_body_chars),
        "attachments": attachments,
    }
    if include_raw_html and raw_html:
        payload["raw_html"] = truncate_untrusted_text(raw_html, max_body_chars)
    return payload


def _parse_list_line(line: bytes) -> Optional[dict[str, Any]]:
    text = line.decode("ascii", errors="replace").strip()
    match = _LIST_RE.match(text)
    if not match:
        return None
    flags = [f for f in match.group("flags").split() if f]
    raw_delim = match.group("delim")
    delimiter = None if raw_delim == "NIL" else raw_delim.strip('"')
    raw_name = match.group("name").strip()
    if raw_name.startswith('"') and raw_name.endswith('"') and len(raw_name) >= 2:
        raw_name = raw_name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return {
        "name": decode_mutf7(raw_name),
        "imap_name": raw_name,
        "delimiter": delimiter,
        "flags": flags,
        "selectable": "\\Noselect" not in flags,
    }


def _parse_fetch_flags(meta: bytes) -> list[str]:
    match = _FLAGS_RE.search(meta)
    if not match:
        return []
    return [token.decode("ascii", errors="replace") for token in match.group(1).split() if token]


def _parse_fetch_uid(meta: bytes) -> Optional[str]:
    match = _UID_FETCH_RE.search(meta)
    return match.group(1).decode("ascii") if match else None


def _parse_fetch_size(meta: bytes) -> Optional[int]:
    match = _SIZE_RE.search(meta)
    return int(match.group(1)) if match else None


def _build_imap_string_arg(value: str) -> str:
    cleaned = value.replace("\r", " ").replace("\n", " ").strip()
    escaped = cleaned.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _is_ascii(value: str) -> bool:
    try:
        value.encode("ascii")
        return True
    except UnicodeEncodeError:
        return False


class UolMailClient:
    def __init__(
        self,
        config: Optional[MailConfig] = None,
        folder_cache_ttl: float = FOLDER_CACHE_TTL_SECONDS,
        retry_delay: float = IMAP_RETRY_DELAY_SECONDS,
    ) -> None:
        self._config = config
        self._folder_cache_ttl = folder_cache_ttl
        self._retry_delay = retry_delay
        self._cache_lock = threading.Lock()
        self._folder_cache: Optional[tuple[tuple[str, int, str], float, list[dict[str, Any]]]] = None

    @property
    def config(self) -> MailConfig:
        if self._config is None:
            return MailConfig.from_env()
        return self._config

    def _run_readonly(self, operation: Callable[[imaplib.IMAP4_SSL], _T]) -> _T:
        """Execute a read-only IMAP operation with one retry on transient network errors."""
        last_error: Optional[Exception] = None
        for attempt in range(2):
            try:
                with self._connect_imap() as conn:
                    return operation(conn)
            except _TRANSIENT_IMAP_ERRORS as exc:
                last_error = exc
                if attempt == 0:
                    if self._retry_delay > 0:
                        time.sleep(self._retry_delay)
                    continue
                raise
        raise last_error  # pragma: no cover

    def _get_cached_folders(self) -> Optional[list[dict[str, Any]]]:
        if self._folder_cache_ttl <= 0:
            return None
        cfg = self.config
        cache_key = (cfg.imap_host, cfg.imap_port, cfg.username)
        now = time.monotonic()
        with self._cache_lock:
            if self._folder_cache is None:
                return None
            key, expires_at, items = self._folder_cache
            if key == cache_key and now < expires_at:
                return [dict(item) for item in items]
            return None

    def _set_cached_folders(self, folders: list[dict[str, Any]]) -> None:
        if self._folder_cache_ttl <= 0:
            return
        cfg = self.config
        cache_key = (cfg.imap_host, cfg.imap_port, cfg.username)
        with self._cache_lock:
            self._folder_cache = (
                cache_key,
                time.monotonic() + self._folder_cache_ttl,
                [dict(item) for item in folders],
            )

    @contextmanager
    def _connect_imap(self) -> Iterator[imaplib.IMAP4_SSL]:
        cfg = self.config
        ctx = ssl.create_default_context()
        conn = imaplib.IMAP4_SSL(
            host=cfg.imap_host,
            port=cfg.imap_port,
            ssl_context=ctx,
            timeout=cfg.timeout,
        )
        try:
            conn.login(cfg.username, cfg.password)
            yield conn
        finally:
            try:
                conn.logout()
            except Exception:
                pass

    def _list_parsed_folders(self, conn: imaplib.IMAP4_SSL) -> list[dict[str, Any]]:
        status, data = conn.list()
        if status != "OK":
            raise RuntimeError("IMAP LIST command failed")
        folders: list[dict[str, Any]] = []
        for item in data or []:
            if not isinstance(item, bytes):
                continue
            parsed = _parse_list_line(item)
            if parsed:
                folders.append(parsed)
        self._set_cached_folders(folders)
        return folders

    def _resolve_imap_folder(self, conn: imaplib.IMAP4_SSL, folder: str) -> str:
        requested = folder.strip() or "INBOX"
        if requested.upper() == "INBOX":
            return "INBOX"
        folders = self._get_cached_folders()
        if folders is None:
            folders = self._list_parsed_folders(conn)
        for parsed in folders:
            if parsed["imap_name"] == requested or parsed["name"] == requested:
                return parsed["imap_name"]
            if parsed["name"].casefold() == requested.casefold():
                return parsed["imap_name"]
        return encode_mutf7(requested)

    def _select_folder(
        self, conn: imaplib.IMAP4_SSL, folder: str, readonly: bool = True
    ) -> tuple[str, int]:
        imap_name = self._resolve_imap_folder(conn, folder)
        status, data = conn.select(_quote_imap_mailbox(imap_name), readonly=readonly)
        if status != "OK":
            raise ValueError(f"Could not open folder '{folder}'")
        count = 0
        if data and data[0]:
            try:
                count = int(data[0].decode("ascii", errors="ignore").strip())
            except ValueError:
                count = 0
        return decode_mutf7(imap_name), count

    def _folder_status(self, conn: imaplib.IMAP4_SSL, imap_name: str) -> dict[str, int]:
        status, data = conn.status(
            _quote_imap_mailbox(imap_name), "(MESSAGES RECENT UNSEEN)"
        )
        counts: dict[str, int] = {}
        if status == "OK" and data:
            line = b" ".join(x for x in data if isinstance(x, bytes)).decode("ascii", errors="replace")
            for key, num in _STATUS_COUNT_RE.findall(line):
                counts[key.lower()] = int(num)
        return counts

    def list_folders(self, include_counts: bool = False) -> dict[str, Any]:
        if not include_counts:
            cached = self._get_cached_folders()
            if cached is not None:
                return {"folders": cached, "total": len(cached)}

        def op(conn: imaplib.IMAP4_SSL) -> dict[str, Any]:
            folders = self._list_parsed_folders(conn)
            if include_counts:
                enriched = []
                for parsed in folders:
                    entry = dict(parsed)
                    if entry["selectable"]:
                        entry["counts"] = self._folder_status(conn, entry["imap_name"])
                    enriched.append(entry)
                return {"folders": enriched, "total": len(enriched)}
            return {"folders": folders, "total": len(folders)}

        return self._run_readonly(op)

    def get_mailbox_status(self, folder: str = "INBOX") -> dict[str, Any]:
        cfg = self.config

        def op(conn: imaplib.IMAP4_SSL) -> dict[str, Any]:
            imap_name = self._resolve_imap_folder(conn, folder)
            counts = self._folder_status(conn, imap_name)
            return {
                "connected": True,
                "imap_host": cfg.imap_host,
                "imap_port": cfg.imap_port,
                "folder": decode_mutf7(imap_name),
                "messages": counts.get("messages"),
                "recent": counts.get("recent"),
                "unseen": counts.get("unseen"),
            }

        return self._run_readonly(op)

    def _fetch_summaries(
        self,
        conn: imaplib.IMAP4_SSL,
        uids: list[str],
        folder: str,
        include_snippet: bool = False,
    ) -> list[dict[str, Any]]:
        if not uids:
            return []
        uid_set = ",".join(uids)
        if include_snippet:
            fetch_query = (
                f"(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (DATE FROM TO CC SUBJECT MESSAGE-ID CONTENT-TYPE)] "
                f"BODY.PEEK[TEXT]<0.{SNIPPET_FETCH_BYTES}>)"
            )
        else:
            fetch_query = "(UID FLAGS RFC822.SIZE BODY.PEEK[HEADER.FIELDS (DATE FROM TO CC SUBJECT MESSAGE-ID CONTENT-TYPE)])"
        status, data = conn.uid("FETCH", uid_set, fetch_query)
        if status != "OK":
            raise RuntimeError("IMAP FETCH failed")

        by_uid: dict[str, dict[str, Any]] = {}
        current_uid: Optional[str] = None
        for item in data or []:
            if not isinstance(item, tuple) or len(item) < 2:
                continue
            meta, chunk_bytes = item[0], item[1]
            if not isinstance(meta, bytes) or not isinstance(chunk_bytes, bytes):
                continue
            uid = _parse_fetch_uid(meta) or current_uid
            if not uid:
                continue
            current_uid = uid
            entry = by_uid.get(uid)
            if entry is None:
                flags = _parse_fetch_flags(meta)
                entry = {
                    "uid": uid,
                    "folder": folder,
                    "date": None,
                    "from": "",
                    "to": "",
                    "subject": "",
                    "message_id": None,
                    "flags": flags,
                    "unread": "\\Seen" not in flags,
                    "size_bytes": _parse_fetch_size(meta),
                    "likely_has_attachments": False,
                }
                if include_snippet:
                    entry["snippet"] = ""
                by_uid[uid] = entry
            else:
                flags = _parse_fetch_flags(meta)
                if flags and not entry["flags"]:
                    entry["flags"] = flags
                    entry["unread"] = "\\Seen" not in flags
                size_bytes = _parse_fetch_size(meta)
                if size_bytes is not None and entry["size_bytes"] is None:
                    entry["size_bytes"] = size_bytes

            meta_upper = meta.upper()
            if b"BODY[TEXT]" in meta_upper:
                entry["snippet"] = _extract_snippet_from_partial_body(chunk_bytes)
            else:
                msg = email.message_from_bytes(chunk_bytes, policy=email.policy.default)
                ctype = _safe_header(msg, "Content-Type").lower()
                entry["date"] = _parse_date_iso(_safe_header(msg, "Date"))
                entry["from"] = _safe_header(msg, "From")
                entry["to"] = _safe_header(msg, "To")
                entry["subject"] = _safe_header(msg, "Subject")
                entry["message_id"] = _safe_header(msg, "Message-ID") or None
                entry["likely_has_attachments"] = "multipart/mixed" in ctype

        return [by_uid[uid] for uid in uids if uid in by_uid]

    def _search_uids(
        self,
        conn: imaplib.IMAP4_SSL,
        criteria: list[str],
        use_utf8: bool = False,
    ) -> list[str]:
        if not criteria:
            criteria = ["ALL"]
        if use_utf8:
            encoded = [c.encode("utf-8") for c in criteria]
            status, data = conn.uid("SEARCH", "CHARSET", "UTF-8", *encoded)
        else:
            status, data = conn.uid("SEARCH", None, *criteria)
        if status != "OK":
            raise imaplib.IMAP4.error("IMAP SEARCH failed")
        if not data or not data[0]:
            return []
        return data[0].decode("ascii", errors="ignore").split()

    def search_messages(
        self,
        query: Optional[str] = None,
        folder: str = "INBOX",
        sender: Optional[str] = None,
        recipient: Optional[str] = None,
        subject: Optional[str] = None,
        since: Optional[str] = None,
        before: Optional[str] = None,
        unread_only: bool = False,
        limit: int = 20,
        page: int = 0,
        include_snippet: bool = False,
    ) -> dict[str, Any]:
        since_date = _parse_iso_date(since, "since") if since else None
        before_date = _parse_iso_date(before, "before") if before else None

        base_criteria: list[str] = []
        if unread_only:
            base_criteria.append("UNSEEN")
        if since_date is not None:
            base_criteria.extend(["SINCE", _format_imap_date(since_date)])
        if before_date is not None:
            base_criteria.extend(["BEFORE", _format_imap_date(before_date)])

        text_criteria: list[str] = []
        text_filters: list[tuple[str, str]] = []
        if sender:
            text_criteria.extend(["FROM", _build_imap_string_arg(sender)])
            text_filters.append(("from", sender))
        if recipient:
            text_criteria.extend(["TO", _build_imap_string_arg(recipient)])
            text_filters.append(("to", recipient))
        if subject:
            text_criteria.extend(["SUBJECT", _build_imap_string_arg(subject)])
            text_filters.append(("subject", subject))
        if query:
            text_criteria.extend(["TEXT", _build_imap_string_arg(query)])
            text_filters.append(("any", query))

        full_criteria = base_criteria + text_criteria
        has_non_ascii = any(not _is_ascii(c) for c in full_criteria)

        def op(conn: imaplib.IMAP4_SSL) -> dict[str, Any]:
            folder_display, _ = self._select_folder(conn, folder, readonly=True)
            used_fallback = False
            try:
                uids = self._search_uids(conn, full_criteria, use_utf8=has_non_ascii)
            except (imaplib.IMAP4.error, UnicodeEncodeError):
                if not text_filters:
                    raise
                used_fallback = True
                candidate_uids = self._search_uids(conn, base_criteria, use_utf8=False)
                candidate_uids.reverse()
                candidate_uids = candidate_uids[:FALLBACK_SCAN_LIMIT]
                candidates = self._fetch_summaries(conn, candidate_uids, folder_display)
                matched = [
                    msg for msg in candidates if _matches_summary_filters(msg, text_filters)
                ]
                total = len(matched)
                start = page * limit
                page_items = matched[start : start + limit]
                if include_snippet and page_items:
                    page_uids = [m["uid"] for m in page_items]
                    page_items = self._fetch_summaries(
                        conn, page_uids, folder_display, include_snippet=True
                    )
                return {
                    "folder": folder_display,
                    "messages": page_items,
                    "total_matches": total,
                    "page": page,
                    "limit": limit,
                    "has_more": start + limit < total,
                    "search_mode": "header_fallback",
                    "scanned_recent_messages": len(candidate_uids),
                }

            uids.reverse()  # newest first
            total = len(uids)
            start = page * limit
            page_uids = uids[start : start + limit]
            messages = self._fetch_summaries(
                conn, page_uids, folder_display, include_snippet=include_snippet
            )
            return {
                "folder": folder_display,
                "messages": messages,
                "total_matches": total,
                "page": page,
                "limit": limit,
                "has_more": start + limit < total,
                "search_mode": "imap_utf8" if (has_non_ascii and not used_fallback) else "imap",
            }

        return self._run_readonly(op)

    def list_messages(
        self,
        folder: str = "INBOX",
        unread_only: bool = False,
        since: Optional[str] = None,
        before: Optional[str] = None,
        limit: int = 20,
        page: int = 0,
        include_snippet: bool = False,
    ) -> dict[str, Any]:
        return self.search_messages(
            folder=folder,
            unread_only=unread_only,
            since=since,
            before=before,
            limit=limit,
            page=page,
            include_snippet=include_snippet,
        )

    def _fetch_raw_message(
        self, conn: imaplib.IMAP4_SSL, uid: str
    ) -> tuple[bytes, list[str]]:
        status, data = conn.uid("FETCH", uid, "(FLAGS BODY.PEEK[])")
        if status != "OK" or not data:
            raise ValueError(f"Message UID {uid} not found")
        for item in data:
            if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
                meta = item[0] if isinstance(item[0], bytes) else b""
                return item[1], _parse_fetch_flags(meta)
        raise ValueError(f"Message UID {uid} not found")

    def get_message(
        self,
        uid: str,
        folder: str = "INBOX",
        include_raw_html: bool = False,
        max_body_chars: int = MAX_BODY_CHARS,
    ) -> dict[str, Any]:
        clean_uid = _validate_uid(uid)

        def op(conn: imaplib.IMAP4_SSL) -> dict[str, Any]:
            folder_display, _ = self._select_folder(conn, folder, readonly=True)
            raw_bytes, flags = self._fetch_raw_message(conn, clean_uid)
            return parse_email_message(
                raw_bytes=raw_bytes,
                uid=clean_uid,
                folder=folder_display,
                flags=flags,
                include_raw_html=include_raw_html,
                max_body_chars=max_body_chars,
            )

        return self._run_readonly(op)

    def get_attachment(
        self,
        uid: str,
        attachment_index: int,
        folder: str = "INBOX",
        metadata_only: bool = False,
    ) -> dict[str, Any]:
        clean_uid = _validate_uid(uid)

        def op(conn: imaplib.IMAP4_SSL) -> dict[str, Any]:
            folder_display, _ = self._select_folder(conn, folder, readonly=True)
            raw_bytes, _ = self._fetch_raw_message(conn, clean_uid)
            msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
            attachments = _extract_attachments(msg)
            if attachment_index < 0 or attachment_index >= len(attachments):
                raise ValueError(
                    f"attachment_index {attachment_index} out of range (message has {len(attachments)} attachments)"
                )
            meta, payload = attachments[attachment_index]
            result: dict[str, Any] = {
                "uid": clean_uid,
                "folder": folder_display,
                **meta,
                "inline_limit_bytes": MAX_INLINE_ATTACHMENT_BYTES,
            }
            if metadata_only:
                return result
            if len(payload) > MAX_INLINE_ATTACHMENT_BYTES:
                raise ValueError(
                    f"Attachment exceeds maximum size of {MAX_INLINE_ATTACHMENT_BYTES} bytes; use metadata_only=true for details"
                )
            result["data_base64"] = base64.b64encode(payload).decode("ascii")
            return result

        return self._run_readonly(op)

    def mark_message_read(
        self, uid: str, folder: str = "INBOX", read: bool = True
    ) -> dict[str, Any]:
        clean_uid = _validate_uid(uid)
        with self._connect_imap() as conn:
            folder_display, _ = self._select_folder(conn, folder, readonly=False)
            op = "+FLAGS.SILENT" if read else "-FLAGS.SILENT"
            status, _ = conn.uid("STORE", clean_uid, op, r"(\Seen)")
            if status != "OK":
                raise RuntimeError("Failed to update message read flag")
            return {
                "success": True,
                "uid": clean_uid,
                "folder": folder_display,
                "read": read,
            }

    def send_email(
        self,
        to: str,
        subject: str,
        body: str,
        cc: Optional[str] = None,
        reply_to_message_id: Optional[str] = None,
    ) -> dict[str, Any]:
        cfg = self.config
        to_clean = _sanitize_header_value(to, "to")
        subject_clean = _sanitize_header_value(subject, "subject")
        if not to_clean:
            raise ValueError("to must not be empty")

        msg = EmailMessage()
        msg["From"] = cfg.username
        msg["To"] = to_clean
        msg["Subject"] = subject_clean
        if cc:
            cc_clean = _sanitize_header_value(cc, "cc")
            if cc_clean:
                msg["Cc"] = cc_clean
        if reply_to_message_id:
            reply_clean = _sanitize_header_value(reply_to_message_id, "reply_to_message_id")
            if reply_clean:
                msg["In-Reply-To"] = reply_clean
                msg["References"] = reply_clean
        msg.set_content(body)

        ctx = ssl.create_default_context()
        if cfg.smtp_port == 465:
            with smtplib.SMTP_SSL(
                cfg.smtp_host, cfg.smtp_port, context=ctx, timeout=cfg.timeout
            ) as smtp:
                smtp.login(cfg.username, cfg.password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=cfg.timeout) as smtp:
                smtp.starttls(context=ctx)
                smtp.login(cfg.username, cfg.password)
                smtp.send_message(msg)
        return {
            "success": True,
            "from": cfg.username,
            "to": to_clean,
            "subject": subject_clean,
        }


def _matches_summary_filters(
    summary: dict[str, Any], filters: list[tuple[str, str]]
) -> bool:
    for field, needle in filters:
        norm_needle = _strip_accents(needle)
        if field == "any":
            haystack = " ".join(
                [
                    summary.get("from") or "",
                    summary.get("to") or "",
                    summary.get("subject") or "",
                ]
            )
            if norm_needle not in _strip_accents(haystack):
                return False
        else:
            if norm_needle not in _strip_accents(summary.get(field) or ""):
                return False
    return True
