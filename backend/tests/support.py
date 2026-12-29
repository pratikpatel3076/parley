import asyncio
import base64
import secrets
from pathlib import Path
from uuid import uuid4

import jwt
from sqlalchemy import select
from sqlalchemy.pool import NullPool

from app.core.config import settings
from app.core.security import NATIVE_ACCESS_TOKEN_TYPE, create_access_token
from app.db.database import Base, build_engine

TEST_ORIGIN = "https://testserver"
NATIVE_AUTH = "/api/v1/auth/native"
TEST_COOKIE_DOMAIN = "testserver.local"
TEST_DB = Path(__file__).parent / ".pytest-parley.db"


def run_statement(statement) -> list[dict]:
    """Run one statement straight against the test database, past the API."""

    async def run() -> list[dict]:
        engine = build_engine(settings.DATABASE_URL, poolclass=NullPool)
        async with engine.begin() as connection:
            result = await connection.execute(statement)
            if not result.returns_rows:
                return []
            return [dict(row) for row in result.mappings()]

    return asyncio.run(run())


def stored_bytes() -> bytes:
    """Everything the database holds: the raw file, or every value of every row."""
    if settings.DATABASE_URL.startswith("sqlite"):
        return TEST_DB.read_bytes()
    return b"\n".join(
        value if isinstance(value, bytes) else str(value).encode("utf-8")
        for table in Base.metadata.sorted_tables
        for row in run_statement(select(table))
        for value in row.values()
    )


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def random_b64(size: int = 32) -> str:
    return b64(secrets.token_bytes(size))


def make_username(prefix: str = "u") -> str:
    return f"{prefix}{uuid4().hex[:12]}"


def auth_headers(origin: str = TEST_ORIGIN) -> dict[str, str]:
    return {"Origin": origin}


def bearer(access_token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {access_token}"}


def native_token_for(cookie_access_token: str) -> str:
    """Mint a native access token for the session behind a cookie access token."""
    claims = jwt.decode(
        cookie_access_token, settings.SECRET_KEY, algorithms=["HS256"]
    )
    return create_access_token(
        claims["sub"], claims["sid"], token_type=NATIVE_ACCESS_TOKEN_TYPE
    )


def register(
    client,
    *,
    username: str | None = None,
    auth_secret: str | None = None,
    public_key: str | None = None,
    origin: str = TEST_ORIGIN,
):
    username = make_username() if username is None else username
    auth_secret = random_b64(32) if auth_secret is None else auth_secret
    public_key = random_b64(32) if public_key is None else public_key
    response = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "authSecret": auth_secret,
            "publicKey": public_key,
        },
        headers=auth_headers(origin),
    )
    return response, username, auth_secret, public_key


def login(
    client,
    username: str,
    auth_secret: str,
    *,
    origin: str = TEST_ORIGIN,
):
    return client.post(
        "/api/v1/auth/login",
        json={"username": username, "authSecret": auth_secret},
        headers=auth_headers(origin),
    )


def native_register(
    client,
    *,
    username: str | None = None,
    auth_secret: str | None = None,
    public_key: str | None = None,
    headers: dict[str, str] | None = None,
):
    """Register through the native endpoint. Sends no Origin unless asked."""
    username = make_username() if username is None else username
    auth_secret = random_b64(32) if auth_secret is None else auth_secret
    public_key = random_b64(32) if public_key is None else public_key
    response = client.post(
        f"{NATIVE_AUTH}/register",
        json={
            "username": username,
            "authSecret": auth_secret,
            "publicKey": public_key,
        },
        headers={} if headers is None else headers,
    )
    return response, username, auth_secret, public_key


def native_login(
    client,
    username: str,
    auth_secret: str,
    *,
    headers: dict[str, str] | None = None,
):
    return client.post(
        f"{NATIVE_AUTH}/login",
        json={"username": username, "authSecret": auth_secret},
        headers={} if headers is None else headers,
    )


def auth_cookies(client) -> tuple[str, str]:
    return (
        client.cookies.get(
            "parley_access",
            domain=TEST_COOKIE_DOMAIN,
            path="/",
        ),
        client.cookies.get(
            "parley_refresh",
            domain=TEST_COOKIE_DOMAIN,
            path="/api/v1/auth",
        ),
    )


def use_auth(client, access: str, refresh: str | None) -> None:
    client.cookies.clear()
    client.cookies.set(
        "parley_access",
        access,
        domain=TEST_COOKIE_DOMAIN,
        path="/",
    )
    if refresh is not None:
        client.cookies.set(
            "parley_refresh",
            refresh,
            domain=TEST_COOKIE_DOMAIN,
            path="/api/v1/auth",
        )


def message_payload(
    recipient: str,
    *,
    marker: bytes = b"opaque-marker",
    nonce: bytes | None = None,
    client_ts: str = "2026-01-01T00:00:00Z",
    client_message_id: str | None = None,
) -> dict[str, str]:
    return {
        "recipient": recipient,
        "client_message_id": (
            client_message_id
            if client_message_id is not None
            else str(uuid4())
        ),
        "nonce": b64(nonce if nonce is not None else secrets.token_bytes(24)),
        "ciphertext": b64(marker),
        "client_ts": client_ts,
    }
