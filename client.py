"""MCP client that signs in with OAuth 2.1 in your browser, then calls the tools.

Run (with backend.py and mcp_server.py running): .venv/bin/python client.py
"""

import asyncio
import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from pydantic import AnyUrl

from mcp.client import Client
from mcp.client.auth import OAuthClientProvider
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client
from mcp.shared.auth import AuthorizationCodeResult, OAuthClientInformationFull, OAuthClientMetadata, OAuthToken

MCP_URL = "http://localhost:8001/mcp"
CALLBACK_PORT = 3030
REDIRECT_URI = f"http://localhost:{CALLBACK_PORT}/callback"


class MemoryTokenStorage:
    # shortcut: tokens live only for this process; persist them (keychain/file) to skip re-login.
    def __init__(self) -> None:
        self.tokens: OAuthToken | None = None
        self.client_info: OAuthClientInformationFull | None = None

    async def get_tokens(self):
        return self.tokens

    async def set_tokens(self, tokens):
        self.tokens = tokens

    async def get_client_info(self):
        return self.client_info

    async def set_client_info(self, client_info):
        self.client_info = client_info


async def open_browser(url: str) -> None:
    print(f"Opening browser to sign in:\n  {url}")
    webbrowser.open(url)


async def wait_for_callback() -> AuthorizationCodeResult:
    """Serve one request on the redirect URI and hand back ?code=&state=."""
    result: dict[str, str | None] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            query = parse_qs(urlsplit(self.path).query)
            result["code"] = query.get("code", [None])[0]
            result["state"] = query.get("state", [None])[0]
            result["error"] = query.get("error", [None])[0]
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<h3>Signed in. You can close this tab.</h3>")

        def log_message(self, *args):
            pass

    server = HTTPServer(("localhost", CALLBACK_PORT), Handler)

    def serve_until_redirect():  # ignore stray hits like /favicon.ico
        while not (result.get("code") or result.get("error")):
            server.handle_request()

    thread = threading.Thread(target=serve_until_redirect, daemon=True)
    thread.start()
    await asyncio.to_thread(thread.join)
    server.server_close()
    if not result.get("code"):
        raise RuntimeError(f"Sign-in failed: {result.get('error') or 'no code returned'}")
    return AuthorizationCodeResult(code=result["code"], state=result["state"])


async def main() -> None:
    http = create_mcp_http_client()
    http.auth = OAuthClientProvider(
        server_url=MCP_URL,
        client_metadata=OAuthClientMetadata(
            client_name="demo-mcp-client",
            redirect_uris=[AnyUrl(REDIRECT_URI)],
            grant_types=["authorization_code"],
            response_types=["code"],
            token_endpoint_auth_method="none",  # public client: PKCE instead of a secret (OAuth 2.1)
        ),
        storage=MemoryTokenStorage(),
        redirect_handler=open_browser,
        callback_handler=wait_for_callback,
    )
    async with http, Client(streamable_http_client(MCP_URL, http_client=http)) as client:
        tools = await client.list_tools()
        print("Tools:", [t.name for t in tools.tools])

        for name, args in [
            ("get_my_profile", {}),
            ("create_order", {"item": "USB-C cable", "quantity": 2}),
            ("list_orders", {"status": "pending"}),
        ]:
            result = await client.call_tool(name, args)
            print(f"\n{name}({args}) ->", json.dumps(result.structured_content, indent=2))


if __name__ == "__main__":
    asyncio.run(main())
