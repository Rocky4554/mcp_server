"""MCP server (OAuth 2.1 resource server) in front of the dummy backend.

Flow:
  1. Client calls /mcp without a token -> 401 + WWW-Authenticate pointing at
     /.well-known/oauth-protected-resource/mcp (RFC 9728), which names the backend as the AS.
  2. Client does OAuth 2.1 with the backend (DCR, auth code + PKCE, user logs in) and gets a token.
  3. Client retries with the bearer token; this server validates it via the backend's /introspect.
  4. Each tool calls the backend API with the user's token; the backend checks it again.
  5. Tools take typed input and return Pydantic models -> inputSchema/outputSchema/structuredContent.

Run: .venv/bin/python mcp_server.py   (http://localhost:8001/mcp, needs backend.py running)
"""

import os
from typing import Annotated, Literal

import httpx2
from pydantic import AnyHttpUrl, BaseModel, Field

from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.shared.auth_utils import check_resource_allowed, resource_url_from_server_url

BACKEND_URL = os.environ.get("BACKEND_URL", "http://localhost:9000")
MCP_URL = os.environ.get("MCP_URL", "http://localhost:8001/mcp")
INTROSPECTION_SECRET = os.environ.get("INTROSPECTION_SECRET", "dev-introspection-secret")
SCOPE = "orders"


class IntrospectionTokenVerifier(TokenVerifier):
    """Asks the backend (RFC 7662) whether a token is live and was issued for this MCP server."""

    async def verify_token(self, token: str) -> AccessToken | None:
        async with httpx2.AsyncClient(timeout=10) as http:
            resp = await http.post(
                f"{BACKEND_URL}/introspect",
                data={"token": token},
                headers={"Authorization": f"Bearer {INTROSPECTION_SECRET}"},
            )
        if resp.status_code != 200:
            return None
        data = resp.json()
        aud = data.get("aud")
        # RFC 8707 audience check: reject tokens minted for some other resource.
        if not data.get("active") or not aud or not check_resource_allowed(resource_url_from_server_url(MCP_URL), aud):
            return None
        return AccessToken(
            token=token,
            client_id=data.get("client_id", ""),
            scopes=(data.get("scope") or "").split(),
            expires_at=data.get("exp"),
            resource=aud,
            subject=data.get("sub"),
            claims=data,
        )


mcp = MCPServer(
    "backend-orders",
    instructions="Read the signed-in user's profile and orders, and place new orders.",
    token_verifier=IntrospectionTokenVerifier(),
    auth=AuthSettings(
        issuer_url=AnyHttpUrl(BACKEND_URL),
        resource_server_url=AnyHttpUrl(MCP_URL),
        required_scopes=[SCOPE],
        validate_token_resource=True,
    ),
)


class BackendError(Exception):
    pass


async def call_backend(method: str, path: str, **kwargs) -> dict | list:
    token = get_access_token()
    if token is None:  # the bearer middleware should make this unreachable
        raise BackendError("Not authenticated")
    # shortcut: forwards the client's token to the backend (fine here: the backend issued it and is the
    # audience's owner). With a third-party API, use token exchange (RFC 8693) instead of passthrough.
    async with httpx2.AsyncClient(base_url=BACKEND_URL, timeout=10) as http:
        resp = await http.request(method, path, headers={"Authorization": f"Bearer {token.token}"}, **kwargs)
    if resp.status_code == 401:
        raise BackendError("Backend says the user is not authenticated; sign in again")
    if resp.status_code >= 400:
        raise BackendError(f"Backend error {resp.status_code}: {resp.json().get('error', resp.text)}")
    return resp.json()


OrderStatus = Literal["pending", "shipped", "delivered"]


class UserProfile(BaseModel):
    user_id: str = Field(description="Backend user id")
    name: str
    email: str


class Order(BaseModel):
    id: str
    item: str
    quantity: int = Field(ge=1)
    status: OrderStatus


class OrderList(BaseModel):
    count: int = Field(description="Number of orders returned")
    orders: list[Order]


@mcp.tool(description="Get the profile of the signed-in user.")
async def get_my_profile() -> UserProfile:
    return UserProfile.model_validate(await call_backend("GET", "/api/me"))


@mcp.tool(description="List the signed-in user's orders, optionally filtered by status.")
async def list_orders(
    status: Annotated[OrderStatus | None, Field(description="Only return orders with this status")] = None,
) -> OrderList:
    params = {"status": status} if status else {}
    orders = [Order.model_validate(o) for o in await call_backend("GET", "/api/orders", params=params)]
    return OrderList(count=len(orders), orders=orders)


@mcp.tool(description="Place a new order for the signed-in user.")
async def create_order(
    item: Annotated[str, Field(min_length=1, max_length=200, description="What to order")],
    quantity: Annotated[int, Field(ge=1, le=100, description="How many, 1-100")],
) -> Order:
    return Order.model_validate(await call_backend("POST", "/api/orders", json={"item": item, "quantity": quantity}))


if __name__ == "__main__":
    mcp.run(transport="streamable-http", host="localhost", port=8001)
