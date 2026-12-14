import base64
import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Final

import bcrypt
import jwt

from app.core.config import settings

# The JWT "typ" claim binds an access token to the transport it was issued for:
# the browser cookie or the native app's Authorization header. Neither
# transport accepts the other's token.
ACCESS_TOKEN_TYPE: Final = "access"
NATIVE_ACCESS_TOKEN_TYPE: Final = "native_access"
_ACCESS_TOKEN_TYPES: Final = frozenset({ACCESS_TOKEN_TYPE, NATIVE_ACCESS_TOKEN_TYPE})

# "Bearer", exactly one space, then an RFC 6750 b64token. RFC 6750 allows more
# than one space; Parley's client sends one, so anything else fails closed. The
# scheme is spelled out letter by letter instead of using re.IGNORECASE, which
# would also let [A-Za-z] match a few non-ASCII letters.
_BEARER = re.compile(r"[Bb][Ee][Aa][Rr][Ee][Rr] ([A-Za-z0-9\-._~+/]+=*)")

# A fixed-format input hashed at import time. Login uses it when the username is
# unknown so that path performs the same bcrypt work as a real wrong secret.
_DUMMY_AUTH_TEXT = base64.b64encode(b"\x00" * 32).decode("ascii")
_DUMMY_AUTH_HASH = bcrypt.hashpw(
    _DUMMY_AUTH_TEXT.encode("ascii"),
    bcrypt.gensalt(rounds=settings.BCRYPT_ROUNDS),
).decode("ascii")


def utcnow() -> datetime:
    """Return naive UTC for SQLite storage and comparisons."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def hash_auth_secret(auth_secret_b64: str) -> str:
    """Hash the base64 text (44 ASCII characters), never the decoded bytes."""
    encoded = auth_secret_b64.encode("ascii")
    return bcrypt.hashpw(
        encoded,
        bcrypt.gensalt(rounds=settings.BCRYPT_ROUNDS),
    ).decode("ascii")


def verify_auth_secret(auth_secret_b64: str, auth_hash: str) -> bool:
    try:
        return bcrypt.checkpw(
            auth_secret_b64.encode("ascii"),
            auth_hash.encode("ascii"),
        )
    except (ValueError, TypeError):
        return False


def dummy_auth_hash() -> str:
    return _DUMMY_AUTH_HASH


def create_refresh_token() -> str:
    return secrets.token_urlsafe(32)


def hash_refresh_token(token: str) -> bytes:
    return hashlib.sha256(token.encode("utf-8")).digest()


def _check_token_type(token_type: str) -> None:
    if token_type not in _ACCESS_TOKEN_TYPES:
        raise ValueError(f"Unknown access token type: {token_type!r}")


def create_access_token(
    user_id: str,
    session_id: str,
    *,
    token_type: str = ACCESS_TOKEN_TYPE,
) -> str:
    _check_token_type(token_type)
    now = datetime.now(timezone.utc)
    payload: dict[str, Any] = {
        "sub": user_id,
        "sid": session_id,
        "typ": token_type,
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def decode_access_token(
    token: str,
    *,
    token_type: str = ACCESS_TOKEN_TYPE,
) -> dict[str, Any] | None:
    _check_token_type(token_type)
    try:
        payload = jwt.decode(
            token,
            settings.SECRET_KEY,
            algorithms=[settings.ALGORITHM],
            options={"require": ["exp", "iat", "sub", "sid", "typ"]},
        )
    except jwt.InvalidTokenError:
        return None
    if payload.get("typ") != token_type:
        return None
    if not isinstance(payload.get("sub"), str) or not isinstance(
        payload.get("sid"), str
    ):
        return None
    return payload


def bearer_token(values: list[str]) -> str | None:
    """Return the token from exactly one well-formed Bearer header, else None."""
    if len(values) != 1:
        return None
    match = _BEARER.fullmatch(values[0])
    return match.group(1) if match else None
