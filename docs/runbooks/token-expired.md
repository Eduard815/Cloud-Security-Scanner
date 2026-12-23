# Runbook: Token expirat sau invalid

API: `401 UNAUTHENTICATED`. UI: redirected to /login. MCP: every tool returns `unauthenticated`.

- Browser sessions last 8 hours and are signed with a key generated at API start: restarting the API signs everyone out. Sign in again with the operator token.
- The operator token is `CSPM_OPERATOR_TOKEN` in `infra/compose/.env` (Compose) or the token file `.cspm/operator-token` (local run). Only its SHA-256 is stored.
- MCP tokens need role `mcp` (`CSPM_MCP_TOKEN`); REST tokens are refused by the MCP server and MCP tokens are refused by the REST API.
- Rotation: put a new value in `.env`, restart `api`; old token rows can be removed with `DELETE FROM api_tokens WHERE name = '...'` (audited outside the app: note it in PROGRESS.md).
- GitHub installation tokens are short-lived and refreshed automatically; `GITHUB_HTTP_401` means the App key or installation id is wrong.
