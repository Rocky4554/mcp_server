"""End-to-end check: starts backend + MCP server, runs the whole OAuth 2.1 flow headlessly.

Run: .venv/bin/python test_e2e.py   (exit code 0 = all checks passed)
"""

import asyncio
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx2
from pydantic import AnyUrl

from client import MemoryTokenStorage
from mcp.client import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientMetadata

HERE = Path(__file__).parent
BACKEND = "http://localhost:9000"
MCP_URL = "http://localhost:8001/mcp"
REDIRECT_URI = "http://localhost:3030/callback"


def ok(msg: str) -> None:
    print(f"PASS  {msg}")


class HeadlessLogin:
    """Plays the user's browser: follows /authorize to the login form and submits the demo credentials."""

    def __init__(self) -> None:
        self.result = AuthorizationCodeResult(code="", state=None)

    async def redirect_handler(self, authorization_url: str) -> None:
        async with httpx2.AsyncClient() as browser:
            to_login = await browser.get(authorization_url, follow_redirects=False)
            assert to_login.status_code == 302, f"/authorize returned {to_login.status_code}: {to_login.text}"
            txn = parse_qs(urlsplit(to_login.headers["location"]).query)["txn"][0]

            wrong = await browser.post(f"{BACKEND}/login/callback", data={"username": "demo", "password": "nope", "txn": txn})
            assert wrong.status_code == 401, f"wrong password returned {wrong.status_code}"
            ok("backend rejects a wrong password")

            done = await browser.post(
                f"{BACKEND}/login/callback", data={"username": "demo", "password": "demo123", "txn": txn}
            )
            assert done.status_code == 302, f"login returned {done.status_code}: {done.text}"
            location = done.headers["location"]
            assert location.startswith(REDIRECT_URI), location
            query = parse_qs(urlsplit(location).query)
            self.result = AuthorizationCodeResult(code=query["code"][0], state=query.get("state", [None])[0])
            ok("user signed in on the backend and got an auth code")

    async def callback_handler(self) -> AuthorizationCodeResult:
        return self.result


async def wait_until_up(url: str) -> None:
    async with httpx2.AsyncClient() as http:
        for _ in range(50):
            try:
                if (await http.get(url)).status_code == 200:
                    return
            except httpx2.TransportError:
                pass
            await asyncio.sleep(0.2)
    raise RuntimeError(f"{url} did not come up")


async def checks() -> None:
    await wait_until_up(f"{BACKEND}/.well-known/oauth-authorization-server")
    await wait_until_up("http://localhost:8001/.well-known/oauth-protected-resource/mcp")

    async with httpx2.AsyncClient() as http:
        # 1. MCP server without a token -> 401 + where to find the auth server
        resp = await http.post(MCP_URL, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                               headers={"Accept": "application/json, text/event-stream"})
        assert resp.status_code == 401, resp.status_code
        www = resp.headers.get("www-authenticate", "")
        assert "resource_metadata=" in www, www
        ok(f"unauthenticated MCP call -> 401, WWW-Authenticate: {www}")

        prm_url = www.split('resource_metadata="')[1].split('"')[0]
        prm = (await http.get(prm_url)).json()
        assert prm["authorization_servers"][0].rstrip("/") == BACKEND, prm
        ok(f"protected-resource metadata names the backend as auth server: {prm['authorization_servers']}")

        asm = (await http.get(f"{BACKEND}/.well-known/oauth-authorization-server")).json()
        assert "S256" in asm["code_challenge_methods_supported"], asm
        assert asm["registration_endpoint"], asm
        ok("backend metadata advertises PKCE S256 and dynamic client registration")

        # 2. Backend API and introspection refuse missing / bad credentials
        assert (await http.get(f"{BACKEND}/api/me")).status_code == 401
        assert (await http.get(f"{BACKEND}/api/me", headers={"Authorization": "Bearer junk"})).status_code == 401
        ok("backend API -> 401 with no token and with a bad token")
        assert (await http.post(f"{BACKEND}/introspect", data={"token": "junk"})).status_code == 401
        ok("introspection endpoint refuses callers without the shared secret")

    # 3. Full OAuth 2.1 flow through the MCP SDK client, then tool calls
    storage = MemoryTokenStorage()
    login = HeadlessLogin()
    http = create_mcp_http_client()
    http.auth = OAuthClientProvider(
        server_url=MCP_URL,
        client_metadata=OAuthClientMetadata(
            client_name="e2e-test-client",
            redirect_uris=[AnyUrl(REDIRECT_URI)],
            grant_types=["authorization_code"],
            response_types=["code"],
            token_endpoint_auth_method="none",
        ),
        storage=storage,
        redirect_handler=login.redirect_handler,
        callback_handler=login.callback_handler,
    )
    async with http, Client(streamable_http_client(MCP_URL, http_client=http)) as client:
        assert storage.tokens is not None and storage.client_info is not None
        ok(f"client registered (client_id={storage.client_info.client_id}) and received a backend token")

        tools = {t.name: t for t in (await client.list_tools()).tools}
        assert set(tools) == {
            "get_my_profile", "list_orders", "create_order",
            "list_documents", "ask_document", "summarize_document", "generate_quiz",
            "list_interview_results", "list_quiz_results", "get_activity", "add_text_document",
        }, tools
        for t in tools.values():
            assert t.input_schema and t.output_schema, t.name
        assert tools["create_order"].input_schema["properties"]["quantity"]["maximum"] == 100
        ok("all tools publish inputSchema and outputSchema")

        profile = await client.call_tool("get_my_profile", {})
        assert not profile.is_error, profile
        assert profile.structured_content == {"user_id": "u_1", "name": "Demo User", "email": "demo@example.com"}
        ok(f"get_my_profile -> {profile.structured_content}")

        created = await client.call_tool("create_order", {"item": "USB-C cable", "quantity": 2})
        assert not created.is_error, created
        assert created.structured_content["status"] == "pending", created.structured_content
        ok(f"create_order -> {created.structured_content}")

        pending = await client.call_tool("list_orders", {"status": "pending"})
        assert not pending.is_error, pending
        ids = [o["id"] for o in pending.structured_content["orders"]]
        assert created.structured_content["id"] in ids and pending.structured_content["count"] == len(ids)
        ok(f"list_orders(status=pending) -> {pending.structured_content}")

        bad = await client.call_tool("create_order", {"item": "x", "quantity": 0})
        assert bad.is_error, bad
        ok("create_order(quantity=0) rejected by input schema")

    # 4. The backend accepts the token the MCP client got, so it was minted for this user
    async with httpx2.AsyncClient() as raw:
        me = await raw.get(f"{BACKEND}/api/me", headers={"Authorization": f"Bearer {storage.tokens.access_token}"})
        assert me.status_code == 200 and me.json()["user_id"] == "u_1", me.text
        ok("backend accepts the OAuth token directly for the same user")

        # 5. A hostile client `state` must never be reflected into the login page (XSS)
        evil = '"><script>alert(1)</script>'
        to_login = await raw.get(f"{BACKEND}/authorize", follow_redirects=False, params={
            "response_type": "code",
            "client_id": storage.client_info.client_id,
            "redirect_uri": REDIRECT_URI,
            "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            "code_challenge_method": "S256",
            "state": evil,
        })
        assert to_login.status_code == 302, to_login.text
        page = await raw.get(to_login.headers["location"])
        assert page.status_code == 200 and "<script>" not in page.text, page.text
        ok("client-supplied state is not reflected into the login page")


def main() -> int:
    logs = tempfile.TemporaryDirectory()
    procs = []
    for script in ("backend.py", "mcp_server.py"):
        log = open(Path(logs.name) / f"{script}.log", "w")
        procs.append((script, log, subprocess.Popen([sys.executable, str(HERE / script)], stdout=log, stderr=log)))
        time.sleep(0.3)
    try:
        asyncio.run(checks())
        print("\nALL CHECKS PASSED")
        return 0
    except Exception as exc:
        print(f"\nFAIL  {type(exc).__name__}: {exc}")
        for script, log, _ in procs:
            log.flush()
            print(f"\n--- {script} log (tail) ---")
            print("".join((Path(logs.name) / f"{script}.log").read_text().splitlines(keepends=True)[-30:]))
        return 1
    finally:
        for _, log, proc in procs:
            proc.terminate()
            proc.wait(timeout=10)
            log.close()


if __name__ == "__main__":
    sys.exit(main())
