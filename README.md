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

Self-check: `.venv/bin/python test_e2e.py` (starts and stops both servers itself). Ports 9000, 8001 and 3030 must be free, so stop any running dev servers first. It does not exercise the rag_project tools.

## Configuration

| Variable | Used by | Default |
|---|---|---|
| `BACKEND_URL` | `backend.py`, `mcp_server.py` | `http://localhost:9000` |
| `MCP_URL` | `mcp_server.py` | `http://localhost:8001/mcp` |
| `RAG_URL` | `mcp_server.py` | `http://localhost:3000` |
| `RAG_EMAIL`, `RAG_PASSWORD` | `mcp_server.py` | unset (rag tools fail without them) |
| `INTROSPECTION_SECRET` | `backend.py`, `mcp_server.py` | dev value, must match on both |

`client.py` listens on `localhost:3030` for the OAuth redirect. Clients must send the RFC 8707 `resource` parameter, or the MCP server rejects their tokens. Token revocation (`/revoke`) is enabled but not covered by the tests.

## Tools

| Tool | Input | Output |
|---|---|---|
| `get_my_profile` | none | `UserProfile {user_id, name, email}` |
| `list_orders` | `status?: pending\|shipped\|delivered` | `OrderList {count, orders[]}` |
| `create_order` | `item: str (1-200)`, `quantity: int (1-100)` | `Order {id, item, quantity, status}` |

### rag_project tools

These call the `rag_project` Express server (`RAG_URL`, default `http://localhost:3000`). It uses its own cookie login, so the MCP server signs in once as a service account and reuses the cookie, logging in again on a 401.

```bash
RAG_EMAIL=you@example.com RAG_PASSWORD=... .venv/bin/python mcp_server.py
```

| Tool | Input | Output |
|---|---|---|
| `list_documents` | none | `{count, documents[{sessionId, originalName, chunkCount, createdAt}]}` |
| `ask_document` | `session_id`, `question` | `{answer, route}` |
| `summarize_document` | `session_id` | `{summary}` (audio dropped) |
| `generate_quiz` | `session_id`, `topic?`, `num_questions? (1-20)` | `{quiz[]}` |
| `list_interview_results` | `document_id?` | `{count, records[]}` |
| `list_quiz_results` | `document_id?` | `{count, records[]}` |
| `get_activity` | `limit? (1-100)` | `{count, records[]}` |
| `add_text_document` | `text`, `title?` | `{sessionId, message}` |

Not exposed: delete document, interview start, LiveKit/Deepgram tokens, auth and password routes.

## Demo shortcuts (change before production)

- Every MCP user acts as the one `RAG_EMAIL` account.
- Users, clients, codes and tokens are in memory. A restart signs everyone out.
- There are no refresh tokens, so users sign in again after 1 hour.
- The MCP server forwards the user's token to the backend. That's fine here because the backend issued it. For a third-party API, use token exchange (RFC 8693).
- `INTROSPECTION_SECRET` defaults to a dev value. Set it to the same random value for both servers.
- Everything runs on plain-HTTP localhost. Use HTTPS anywhere else.
