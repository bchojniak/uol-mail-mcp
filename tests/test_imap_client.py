import email.message
import imaplib
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "uol-mail-mcp-server"))

import imap_client


def _build_sample_email() -> bytes:
    msg = email.message.EmailMessage()
    msg["From"] = "Growth Supplements <pedidos@gsuplementos.com.br>"
    msg["To"] = "user@uol.com.br"
    msg["Subject"] = "Pedido aprovado — código de rastreio"
    msg["Date"] = "Sat, 28 Nov 2026 20:00:00 -0300"
    msg["Message-ID"] = "<order-123@gsuplementos.com.br>"
    msg.set_content(
        "<html><head><style>body{color:red}</style></head>"
        "<body><h1>Pedido aprovado!</h1>"
        "<p>Acompanhe em <a href='https://rastreio.example/BR123'>Rastrear pedido</a>.</p>"
        "</body></html>",
        subtype="html",
    )
    msg.add_attachment(
        b"PDF-CONTENT",
        maintype="application",
        subtype="pdf",
        filename="nota-fiscal.pdf",
    )
    return msg.as_bytes()


class ImapClientTests(unittest.TestCase):
    def test_mutf7_roundtrip(self):
        for name in ("INBOX", "Enviadas", "Promoções", "Ação & Saúde", "Lixo Eletrônico"):
            encoded = imap_client.encode_mutf7(name)
            self.assertEqual(imap_client.decode_mutf7(encoded), name)

    def test_html_to_text_preserves_links_and_strips_style(self):
        text = imap_client.html_to_text(
            "<style>.x{display:none}</style><p>Olá <b>Bruno</b></p>"
            "<a href='https://example.com/track'>Rastrear</a>"
        )
        self.assertIn("Olá Bruno", text)
        self.assertIn("Rastrear (https://example.com/track)", text)
        self.assertNotIn("display:none", text)

    def test_parse_email_message_html_and_attachment(self):
        raw = _build_sample_email()
        parsed = imap_client.parse_email_message(raw, uid="42", folder="INBOX", flags=[])
        self.assertEqual(parsed["uid"], "42")
        self.assertTrue(parsed["unread"])
        self.assertEqual(parsed["body_source"], "text/html")
        self.assertIn("Pedido aprovado!", parsed["body"])
        self.assertIn("https://rastreio.example/BR123", parsed["body"])
        self.assertEqual(len(parsed["attachments"]), 1)
        self.assertEqual(parsed["attachments"][0]["filename"], "nota-fiscal.pdf")
        self.assertEqual(parsed["attachments"][0]["size_bytes"], len(b"PDF-CONTENT"))

    def test_search_falls_back_on_utf8_imap_error(self):
        cfg = imap_client.MailConfig(
            imap_host="imap.uol.com.br",
            imap_port=993,
            smtp_host="smtps.uol.com.br",
            smtp_port=465,
            username="user@uol.com.br",
            password="secret",
        )
        client = imap_client.UolMailClient(cfg)

        fake_conn = MagicMock()
        fake_conn.select.return_value = ("OK", [b"2"])

        def uid_side_effect(cmd, *args):
            if cmd == "SEARCH" and args and args[0] == "CHARSET":
                raise imaplib.IMAP4.error("BAD CHARSET not supported")
            if cmd == "SEARCH":
                return ("OK", [b"10 11"])
            if cmd == "FETCH":
                header_10 = b"Date: Sat, 28 Nov 2026 10:00:00 -0300\r\nFrom: a@example.com\r\nTo: user@uol.com.br\r\nSubject: Outro assunto\r\n\r\n"
                header_11 = b"Date: Sat, 28 Nov 2026 12:00:00 -0300\r\nFrom: pedidos@gsuplementos.com.br\r\nTo: user@uol.com.br\r\nSubject: =?utf-8?q?Aprova=C3=A7=C3=A3o_Growth?=\r\n\r\n"
                return (
                    "OK",
                    [
                        (b"2 (UID 11 FLAGS () RFC822.SIZE 1200 BODY[HEADER.FIELDS (...)] {100}", header_11),
                        (b"1 (UID 10 FLAGS (\\Seen) RFC822.SIZE 900 BODY[HEADER.FIELDS (...)] {100}", header_10),
                    ],
                )
            return ("OK", [])

        fake_conn.uid.side_effect = uid_side_effect

        with patch.object(client, "_connect_imap") as mock_connect:
            mock_connect.return_value.__enter__.return_value = fake_conn
            result = client.search_messages(query="aprovação")

        self.assertEqual(result["search_mode"], "header_fallback")
        self.assertEqual(result["total_matches"], 1)
        self.assertEqual(result["messages"][0]["uid"], "11")
        self.assertTrue(result["messages"][0]["unread"])

    def test_validate_uid_rejects_injection(self):
        with self.assertRaises(ValueError):
            imap_client._validate_uid("1:*")
        with self.assertRaises(ValueError):
            imap_client._validate_uid("12\r\nLOGOUT")


if __name__ == "__main__":
    unittest.main()
