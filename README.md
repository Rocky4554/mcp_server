# MCP server with OAuth 2.1 (Python SDK)

```
MCP client ──(1) call /mcp, no token──────────────▶ MCP server :8001  ── 401 + WWW-Authenticate
           ──(2) discover + register + login ─────▶ backend   :9000  (OAuth 2.1 AS: PKCE S256, DCR)
           ◀────────────── access token ───────────
           ──(3) call /mcp with Bearer token ─────▶ MCP server ──(4) /introspect ──▶ backend
                                                     tool ──(5) /api/* + token ──▶ backend checks user again
           ◀──(6) structuredContent (validated by outputSchema) ──
```

| File | What it is |
|---|---|
| `backend.py` | Dummy backend: OAuth 2.1 authorization server (login page, `/token`, `/introspect`) + API (`/api/me`, `/api/orders`) |
| `mcp_server.py` | MCP resource server: validates tokens via introspection, tools call the backend |
| `client.py` | MCP client: signs in through your browser, then calls the tools |
| `test_e2e.py` | Starts both servers and checks the whole flow headlessly |

## Run

```bash
/opt/homebrew/bin/python3.13 -m venv .venv
.venv/bin/pip install -r requirements.txt

.venv/bin/python backend.py      # terminal 1
.venv/bin/python mcp_server.py   # terminal 2
.venv/bin/python client.py       # terminal 3, sign in as demo / demo123
```

Self-check: `.venv/bin/python test_e2e.py` (starts and stops both servers itself).

## Tools

| Tool | Input | Output |
|---|---|---|
| `get_my_profile` | none | `UserProfile {user_id, name, email}` |
| `list_orders` | `status?: pending\|shipped\|delivered` | `OrderList {count, orders[]}` |
| `create_order` | `item: str (1-200)`, `quantity: int (1-100)` | `Order {id, item, quantity, status}` |

## Demo shortcuts (change before production)

- Users, clients, codes and tokens are in memory. A restart signs everyone out.
- There are no refresh tokens, so users sign in again after 1 hour.
- The MCP server forwards the user's token to the backend. That's fine here because the backend issued it. For a third-party API, use token exchange (RFC 8693).
- `INTROSPECTION_SECRET` defaults to a dev value. Set it to the same random value for both servers.
- Everything runs on plain-HTTP localhost. Use HTTPS anywhere else.
