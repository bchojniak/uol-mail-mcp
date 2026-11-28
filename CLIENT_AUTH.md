# Private MCP client access

Every MCP HTTP request (local, Tailscale, or OpenAI tunnel) is checked for the `X-UOL-Mail-MCP-Key` header before reaching FastMCP or IMAP.

## Issue keys

```bash
python3 deploy/manage_access.py issue grok-bot
python3 deploy/manage_access.py issue local-client
```

Keys are written to `.access/<client>.key` (mode `0600`) and their SHA-256 digests are stored in `.access/clients.json`. `.access/` is excluded from Git and Docker builds.

## Rotate or revoke

```bash
python3 deploy/manage_access.py rotate grok-bot
python3 deploy/manage_access.py revoke local-client
```

Apply the updated single-line `.access/clients.json` as `UOL_MAIL_MCP_CLIENTS` in Railway and redeploy.

## Optional write permissions

Read-only mode is enabled by default (`UOL_MAIL_MCP_READ_ONLY=true`). To allow `mark_message_read` or `send_email` for a specific client:

1. Set `UOL_MAIL_MCP_READ_ONLY=false` on the Railway service.
2. Run `python3 deploy/manage_access.py grant-write <client>` and update `UOL_MAIL_MCP_CLIENTS`.
