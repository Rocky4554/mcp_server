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
import re
from typing import Annotated, Any, Literal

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
    instructions="Read the signed-in user's profile and orders, and place new orders. "
    "Also work with rag_project documents: list them, ask questions, summarize, make quizzes, read history.",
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


# ---- rag_project tools -------------------------------------------------------------------------
# rag_project authenticates with its own JWT cookie (not our OAuth token), so we log in once with a
# service account and reuse the cookie.
# shortcut: every MCP user acts as this one rag account; upgrade to per-user mapping if others connect.
RAG_URL = os.environ.get("RAG_URL", "http://localhost:3000")
RAG_EMAIL = os.environ.get("RAG_EMAIL", "")
RAG_PASSWORD = os.environ.get("RAG_PASSWORD", "")
_rag_cookie: str | None = None


async def _rag_login(http: httpx2.AsyncClient) -> str:
    if not RAG_EMAIL or not RAG_PASSWORD:
        raise BackendError("Set RAG_EMAIL and RAG_PASSWORD for the MCP server")
    resp = await http.post("/api/auth/login", json={"email": RAG_EMAIL, "password": RAG_PASSWORD})
    if resp.status_code != 200:
        raise BackendError(f"rag_project login failed ({resp.status_code})")
    # Read Set-Cookie by hand: the cookie is `secure` in production and a cookie jar would drop it.
    for header in resp.headers.get_list("set-cookie"):
        if m := re.match(r"access_token=([^;]+)", header):
            return m.group(1)
    raise BackendError("rag_project login returned no access_token cookie")


async def call_rag(method: str, path: str, **kwargs) -> dict | list:
    global _rag_cookie
    # LLM + vector search + (for summary) TTS can be slow, so the timeout is long.
    async with httpx2.AsyncClient(base_url=RAG_URL, timeout=120) as http:
        for attempt in (1, 2):
            if _rag_cookie is None:
                _rag_cookie = await _rag_login(http)
            resp = await http.request(method, path, headers={"Cookie": f"access_token={_rag_cookie}"}, **kwargs)
            if resp.status_code == 401 and attempt == 1:  # expired cookie: log in again once
                _rag_cookie = None
                continue
            break
    try:
        body = resp.json()
    except ValueError:  # Express sends HTML for unknown routes
        body = {"error": resp.text[:200]}
    if resp.status_code >= 400:
        raise BackendError(f"rag_project error {resp.status_code}: {body.get('error', body)}")
    return body


SessionId = Annotated[str, Field(min_length=1, description="Document sessionId from list_documents")]


class RagDocument(BaseModel):
    sessionId: str
    originalName: str | None = None
    chunkCount: int | None = None
    createdAt: str | None = None


class RagDocumentList(BaseModel):
    count: int
    documents: list[RagDocument]


class RagAnswer(BaseModel):
    answer: str
    route: str | None = Field(default=None, description="How rag_project routed the question")


class RagSummary(BaseModel):
    summary: str


class RagQuiz(BaseModel):
    quiz: list[dict[str, Any]] = Field(description="Multiple-choice questions as returned by rag_project")


class RagRecords(BaseModel):
    count: int
    records: list[dict[str, Any]]


class RagNewDocument(BaseModel):
    sessionId: str
    message: str


@mcp.tool(description="List the documents uploaded to rag_project. Use the sessionId with the other rag tools.")
async def list_documents() -> RagDocumentList:
    docs = [RagDocument.model_validate(d) for d in (await call_rag("GET", "/api/history/documents"))["documents"]]
    return RagDocumentList(count=len(docs), documents=docs)


@mcp.tool(description="Ask a question about a document (RAG over its content).")
async def ask_document(
    session_id: SessionId,
    question: Annotated[str, Field(min_length=1, max_length=2000)],
) -> RagAnswer:
    return RagAnswer.model_validate(await call_rag("POST", "/api/chat", json={"sessionId": session_id, "question": question}))


@mcp.tool(description="Summarize a document. Returns text only (the audio rag_project also generates is dropped).")
async def summarize_document(session_id: SessionId) -> RagSummary:
    # Drops the base64 audio on purpose: it is large and useless to a text client.
    data = await call_rag("POST", "/api/summary", json={"sessionId": session_id})
    return RagSummary(summary=data["summary"])


@mcp.tool(description="Generate a multiple-choice quiz from a document. This is saved to the quiz history.")
async def generate_quiz(
    session_id: SessionId,
    topic: Annotated[str | None, Field(max_length=200, description="Focus topic; default is general")] = None,
    num_questions: Annotated[int, Field(ge=1, le=20, description="How many questions")] = 5,
) -> RagQuiz:
    body: dict[str, Any] = {"sessionId": session_id, "numQuestions": num_questions}
    if topic:
        body["topic"] = topic
    return RagQuiz.model_validate(await call_rag("POST", "/api/quiz", json=body))


@mcp.tool(description="List past interview results, optionally only for one document (by document id, not sessionId).")
async def list_interview_results(
    document_id: Annotated[str | None, Field(description="Filter by document id")] = None,
) -> RagRecords:
    results = (await call_rag("GET", "/api/history/interviews", params={"documentId": document_id} if document_id else {}))["results"]
    return RagRecords(count=len(results), records=results)


@mcp.tool(description="List past quiz results, optionally only for one document (by document id, not sessionId).")
async def list_quiz_results(
    document_id: Annotated[str | None, Field(description="Filter by document id")] = None,
) -> RagRecords:
    results = (await call_rag("GET", "/api/history/quizzes", params={"documentId": document_id} if document_id else {}))["results"]
    return RagRecords(count=len(results), records=results)


@mcp.tool(description="Get the recent activity log of the rag_project account.")
async def get_activity(limit: Annotated[int, Field(ge=1, le=100)] = 20) -> RagRecords:
    items = (await call_rag("GET", "/api/history/activity", params={"limit": limit}))["activity"]
    return RagRecords(count=len(items), records=items)


@mcp.tool(description="Add pasted text to rag_project as a new document. Returns its sessionId.")
async def add_text_document(
    text: Annotated[str, Field(min_length=1, max_length=500_000)],
    title: Annotated[str, Field(max_length=200)] = "Pasted Text",
) -> RagNewDocument:
    return RagNewDocument.model_validate(await call_rag("POST", "/api/upload/text", json={"text": text, "title": title}))


if __name__ == "__main__":
    mcp.run(transport="streamable-http", host="localhost", port=8001)
