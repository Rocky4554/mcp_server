"""Dummy backend: OAuth 2.1 Authorization Server + protected REST API.

OAuth (via the MCP SDK's spec-compliant handlers):
  /.well-known/oauth-authorization-server  RFC 8414 metadata
  /register                                RFC 7591 dynamic client registration
  /authorize  -> /login                    auth-code + PKCE (S256), user signs in here
  /token                                   code -> access token (PKCE verified)
  /introspect                              RFC 7662, used by the MCP server

Dummy API (every call re-checks the bearer token):
  GET  /api/me
  GET  /api/orders?status=...
  POST /api/orders  {"item": str, "quantity": int}

Run: .venv/bin/python backend.py   (http://localhost:9000)
"""

import html
import os
import secrets
import time

import uvicorn
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.routing import Route

from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    construct_redirect_uri,
)
from mcp.server.auth.routes import create_auth_routes
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken

BACKEND_URL = os.environ.get("BACKEND_URL", "http://localhost:9000")
SCOPE = "orders"
# Shared secret the MCP server sends to /introspect (RFC 7662 says introspection must be protected).
INTROSPECTION_SECRET = os.environ.get("INTROSPECTION_SECRET", "dev-introspection-secret")
TOKEN_TTL = 3600

# shortcut: hardcoded demo users and in-memory stores, swap for your user DB / Redis before production.
USERS = {
    "demo": {"password": "demo123", "user_id": "u_1", "name": "Demo User", "email": "demo@example.com"},
}
ORDERS: dict[str, list[dict]] = {"u_1": [{"id": "o_1", "item": "Keyboard", "quantity": 1, "status": "delivered"}]}


class BackendOAuthProvider(OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]):
    def __init__(self) -> None:
        self.clients: dict[str, OAuthClientInformationFull] = {}
        self.pending: dict[str, AuthorizationParams] = {}  # state -> authorize params, until the user logs in
        self.pending_client: dict[str, str] = {}
        self.codes: dict[str, AuthorizationCode] = {}
        self.tokens: dict[str, AccessToken] = {}

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        return self.clients.get(client_id)

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        assert client_info.client_id
        self.clients[client_info.client_id] = client_info

    async def authorize(self, client: OAuthClientInformationFull, params: AuthorizationParams) -> str:
        # The SDK already validated client, redirect_uri and PKCE challenge; send the user to our login page.
        # Our own login id, never the client's `state` (attacker-controlled; would be reflected into HTML).
        txn = secrets.token_urlsafe(16)
        self.pending[txn] = params
        self.pending_client[txn] = client.client_id or ""
        return f"{BACKEND_URL}/login?txn={txn}"

    async def complete_login(self, username: str, password: str, txn: str) -> str:
        if txn not in self.pending:
            raise HTTPException(400, "Unknown or expired login")
        user = USERS.get(username)
        if user is None or not secrets.compare_digest(user["password"], password):
            raise HTTPException(401, "Invalid username or password")  # txn kept so the user can retry
        params, client_id = self.pending.pop(txn), self.pending_client.pop(txn)
        code = AuthorizationCode(
            code=secrets.token_urlsafe(32),
            client_id=client_id,
            scopes=params.scopes or [SCOPE],
            expires_at=time.time() + 300,
            code_challenge=params.code_challenge,
            redirect_uri=params.redirect_uri,
            redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
            resource=params.resource,  # RFC 8707: token audience = the MCP server
            subject=user["user_id"],
        )
        self.codes[code.code] = code
        return construct_redirect_uri(str(params.redirect_uri), code=code.code, state=params.state)

    async def load_authorization_code(self, client: OAuthClientInformationFull, authorization_code: str):
        return self.codes.get(authorization_code)

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        self.codes.pop(authorization_code.code, None)  # codes are single-use
        token = secrets.token_urlsafe(32)
        self.tokens[token] = AccessToken(
            token=token,
            client_id=authorization_code.client_id,
            scopes=authorization_code.scopes,
            expires_at=int(time.time()) + TOKEN_TTL,
            resource=authorization_code.resource,
            subject=authorization_code.subject,
        )
        return OAuthToken(
            access_token=token, token_type="Bearer", expires_in=TOKEN_TTL, scope=" ".join(authorization_code.scopes)
        )

    async def load_access_token(self, token: str) -> AccessToken | None:
        access = self.tokens.get(token)
        if access and access.expires_at and access.expires_at < time.time():
            del self.tokens[token]
            return None
        return access

    # shortcut: no refresh tokens, clients re-run the login after 1h; add rotation-based refresh for production.
    async def load_refresh_token(self, client, refresh_token):
        return None

    async def exchange_refresh_token(self, client, refresh_token, scopes):
        raise NotImplementedError

    async def revoke_token(self, token) -> None:
        self.tokens.pop(token.token, None)


provider = BackendOAuthProvider()


async def login_page(request: Request) -> Response:
    txn = request.query_params.get("txn", "")
    if txn not in provider.pending:
        raise HTTPException(400, "Unknown or expired login")
    return HTMLResponse(f"""<!DOCTYPE html><html><head><title>Sign in</title></head>
<body style="font-family:sans-serif;max-width:360px;margin:60px auto">
<h2>Sign in to Backend</h2><p>Demo account: <b>demo</b> / <b>demo123</b></p>
<form method="post" action="/login/callback">
<input type="hidden" name="txn" value="{html.escape(txn)}">
<p><label>Username<br><input name="username" autocomplete="username" required></label></p>
<p><label>Password<br><input name="password" type="password" autocomplete="current-password" required></label></p>
<button type="submit">Sign in</button></form></body></html>""")


async def login_callback(request: Request) -> Response:
    form = await request.form()
    username, password, txn = form.get("username"), form.get("password"), form.get("txn")
    if not all(isinstance(v, str) and v for v in (username, password, txn)):
        raise HTTPException(400, "username, password and txn are required")
    return RedirectResponse(await provider.complete_login(username, password, txn), status_code=302)


async def introspect(request: Request) -> Response:
    if request.headers.get("authorization") != f"Bearer {INTROSPECTION_SECRET}":
        return JSONResponse({"error": "invalid_client"}, status_code=401)
    form = await request.form()
    token = form.get("token")
    access = await provider.load_access_token(token) if isinstance(token, str) else None
    if access is None:
        return JSONResponse({"active": False})
    return JSONResponse({
        "active": True,
        "client_id": access.client_id,
        "scope": " ".join(access.scopes),
        "exp": access.expires_at,
        "sub": access.subject,
        "aud": access.resource,
        "iss": BACKEND_URL,
        "token_type": "Bearer",
    })


async def authenticated_user(request: Request) -> dict:
    """The backend's own auth check: every API call must carry a live token from this server."""
    header = request.headers.get("authorization", "")
    access = await provider.load_access_token(header[7:]) if header.lower().startswith("bearer ") else None
    if access is None:
        raise HTTPException(401, "not_authenticated", headers={"WWW-Authenticate": "Bearer"})
    if SCOPE not in access.scopes:
        raise HTTPException(403, "insufficient_scope", headers={"WWW-Authenticate": f'Bearer scope="{SCOPE}"'})
    return next(u for u in USERS.values() if u["user_id"] == access.subject)


async def api_me(request: Request) -> Response:
    user = await authenticated_user(request)
    return JSONResponse({k: user[k] for k in ("user_id", "name", "email")})


async def api_orders(request: Request) -> Response:
    user = await authenticated_user(request)
    orders = ORDERS.setdefault(user["user_id"], [])
    if request.method == "POST":
        body = await request.json()
        item, quantity = body.get("item"), body.get("quantity")
        if not isinstance(item, str) or not item.strip() or not isinstance(quantity, int) or not 1 <= quantity <= 100:
            return JSONResponse({"error": "item must be non-empty, quantity 1-100"}, status_code=422)
        order = {"id": f"o_{secrets.token_hex(4)}", "item": item.strip(), "quantity": quantity, "status": "pending"}
        orders.append(order)
        return JSONResponse(order, status_code=201)
    status = request.query_params.get("status")
    return JSONResponse([o for o in orders if status is None or o["status"] == status])


def http_error(request: Request, exc: HTTPException) -> Response:
    return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)


routes = create_auth_routes(
    provider=provider,
    issuer_url=AnyHttpUrl(BACKEND_URL),
    client_registration_options=ClientRegistrationOptions(enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]),
    revocation_options=RevocationOptions(enabled=True),
) + [
    Route("/login", login_page, methods=["GET"]),
    Route("/login/callback", login_callback, methods=["POST"]),
    Route("/introspect", introspect, methods=["POST"]),
    Route("/api/me", api_me, methods=["GET"]),
    Route("/api/orders", api_orders, methods=["GET", "POST"]),
]

app = Starlette(routes=routes, exception_handlers={HTTPException: http_error})

if __name__ == "__main__":
    uvicorn.run(app, host="localhost", port=9000)
