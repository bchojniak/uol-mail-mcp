# UOL Mail MCP

Authenticated Streamable HTTP MCP server for reading and searching a UOL Mail (`@uol.com.br`) mailbox over IMAP, following the same private Railway worker architecture as `whatsapp-mcp`.

## Features

- **Read-only by default** (`UOL_MAIL_MCP_READ_ONLY=true`) using IMAP `BODY.PEEK` so reading or searching never marks emails as read.
- **Per-client API key authentication** (`X-UOL-Mail-MCP-Key`) stored as SHA-256 digests in `UOL_MAIL_MCP_CLIENTS`.
- **Prompt-injection boundary**: every read response is wrapped with `security_notice` and bounded text/result sizes.
- **Private transport only**: loopback Streamable HTTP exposed via **Tailscale Serve** (tailnet-only HTTPS, never Funnel) and/or an optional **OpenAI Secure MCP Tunnel** — no public Railway domain required.
- **Portuguese / UOL friendly**: decodes IMAP modified UTF-7 folder names, RFC 2047 headers, HTML emails to readable text with preserved links, and falls back to accent-insensitive filtering if the IMAP server rejects UTF-8 search.

## Tools

Read tools (enabled by default):

- `list_folders` — list IMAP folders (with optional message/unseen counts)
- `list_messages` — list recent messages in a folder (newest first)
- `search_messages` — filter by free-text query, sender, recipient, subject, date range, unread status
- `get_message` — fetch full headers, plain text (or HTML-converted text), flags, and attachment metadata
- `get_attachment` — retrieve an attachment as base64 (max 5 MiB)
- `get_mailbox_status` — check IMAP connectivity and folder counts

Optional write tools (disabled by default; require `UOL_MAIL_MCP_READ_ONLY=false` and explicit per-client grant):

- `mark_message_read`
- `send_email` (via `smtps.uol.com.br:465`)

## Documentation

- [RAILWAY.md](RAILWAY.md) — private Railway worker deployment, Tailscale & optional OpenAI Tunnel
- [CLIENT_AUTH.md](CLIENT_AUTH.md) — issuing, rotating, and revoking client keys
