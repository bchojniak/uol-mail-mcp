import asyncio
import hashlib
import json
import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "uol-mail-mcp-server"))

KEY = "k" * 43
RESTRICTED_KEY = "r" * 43
POLICY = json.dumps(
    {
        "grok-bot": {
            "key_sha256": hashlib.sha256(KEY.encode("ascii")).hexdigest(),
            "enabled": True,
        },
        "status-only": {
            "key_sha256": hashlib.sha256(RESTRICTED_KEY.encode("ascii")).hexdigest(),
            "enabled": True,
            "tools": ["get_mailbox_status"],
        },
    }
)


class McpHttpTests(unittest.TestCase):
    def test_healthz_auth_and_tool_enforcement(self):
        async def run():
            with patch.dict(
                os.environ,
                {
                    "UOL_MAIL_MCP_CLIENTS": POLICY,
                    "UOL_MAIL_MCP_READ_ONLY": "true",
                },
                clear=False,
            ):
                import main as server_main

                app = server_main.create_http_app()
                async with server_main.mcp.session_manager.run():
                    transport = httpx.ASGITransport(app=app)
                    async with httpx.AsyncClient(
                        transport=transport, base_url="http://127.0.0.1:8000"
                    ) as client:
                        # 1. Health check works without key
                        resp = await client.get("/healthz")
                        self.assertEqual(resp.status_code, 200)
                        self.assertEqual(resp.json(), {"ok": True})

                        # 2. Anonymous MCP request rejected
                        resp = await client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
                        self.assertEqual(resp.status_code, 401)

                        # 3. Authenticated tools/list exposes only the 6 read tools
                        headers = {
                            "X-UOL-Mail-MCP-Key": KEY,
                            "Accept": "application/json, text/event-stream",
                        }
                        resp = await client.post(
                            "/mcp",
                            headers=headers,
                            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                        )
                        self.assertEqual(resp.status_code, 200)
                        tools = {t["name"] for t in resp.json()["result"]["tools"]}
                        self.assertEqual(
                            tools,
                            {
                                "list_folders",
                                "list_messages",
                                "search_messages",
                                "get_message",
                                "get_attachment",
                                "get_mailbox_status",
                            },
                        )

                        # 4. Restricted client only sees allowed tools in tools/list and cannot call list_messages (403)
                        restricted_headers = {
                            "X-UOL-Mail-MCP-Key": RESTRICTED_KEY,
                            "Accept": "application/json, text/event-stream",
                        }
                        resp = await client.post(
                            "/mcp",
                            headers=restricted_headers,
                            json={"jsonrpc": "2.0", "id": 10, "method": "tools/list", "params": {}},
                        )
                        self.assertEqual(resp.status_code, 200)
                        restricted_tools = {t["name"] for t in resp.json()["result"]["tools"]}
                        self.assertEqual(restricted_tools, {"get_mailbox_status"})

                        resp = await client.post(
                            "/mcp",
                            headers=restricted_headers,
                            json={
                                "jsonrpc": "2.0",
                                "id": 2,
                                "method": "tools/call",
                                "params": {"name": "list_messages", "arguments": {}},
                            },
                        )
                        self.assertEqual(resp.status_code, 403)

                        # 5. Permitted tool wraps result with security_notice
                        with patch.object(
                            server_main.mail_client,
                            "list_folders",
                            return_value={"folders": [{"name": "INBOX"}], "total": 1},
                        ):
                            resp = await client.post(
                                "/mcp",
                                headers=headers,
                                json={
                                    "jsonrpc": "2.0",
                                    "id": 3,
                                    "method": "tools/call",
                                    "params": {"name": "list_folders", "arguments": {}},
                                },
                            )
                        self.assertEqual(resp.status_code, 200)
                        result = resp.json()["result"]
                        structured = result.get("structuredContent") or json.loads(result["content"][0]["text"])
                        payload = structured.get("result", structured)
                        self.assertIn("security_notice", payload)
                        self.assertEqual(payload["data"]["total"], 1)

                        # 6. Multimodal get_attachment returns ImageContent for images and EmbeddedResource for PDFs
                        with patch.object(
                            server_main.mail_client,
                            "get_attachment",
                            return_value={
                                "uid": "42",
                                "folder": "INBOX",
                                "attachment_index": 0,
                                "filename": "receipt.png",
                                "content_type": "image/png",
                                "size_bytes": 4,
                                "content_id": None,
                                "inline_limit_bytes": 5 * 1024 * 1024,
                                "data_base64": "iVBORw==",
                            },
                        ):
                            resp = await client.post(
                                "/mcp",
                                headers=headers,
                                json={
                                    "jsonrpc": "2.0",
                                    "id": 4,
                                    "method": "tools/call",
                                    "params": {
                                        "name": "get_attachment",
                                        "arguments": {"uid": "42", "attachment_index": 0},
                                    },
                                },
                            )
                        self.assertEqual(resp.status_code, 200)
                        att_content = resp.json()["result"]["content"]
                        self.assertEqual(att_content[0]["type"], "text")
                        self.assertEqual(att_content[1]["type"], "image")
                        self.assertEqual(att_content[1]["mimeType"], "image/png")

                        with patch.object(
                            server_main.mail_client,
                            "get_attachment",
                            return_value={
                                "uid": "42",
                                "folder": "INBOX",
                                "attachment_index": 1,
                                "filename": "nota.pdf",
                                "content_type": "application/pdf",
                                "size_bytes": 10,
                                "content_id": None,
                                "inline_limit_bytes": 5 * 1024 * 1024,
                                "data_base64": "JVBERi0=",
                            },
                        ):
                            resp = await client.post(
                                "/mcp",
                                headers=headers,
                                json={
                                    "jsonrpc": "2.0",
                                    "id": 5,
                                    "method": "tools/call",
                                    "params": {
                                        "name": "get_attachment",
                                        "arguments": {"uid": "42", "attachment_index": 1},
                                    },
                                },
                            )
                        self.assertEqual(resp.status_code, 200)
                        pdf_content = resp.json()["result"]["content"]
                        self.assertEqual(pdf_content[1]["type"], "resource")
                        self.assertEqual(pdf_content[1]["resource"]["mimeType"], "application/pdf")

        asyncio.run(run())


if __name__ == "__main__":
    unittest.main()
