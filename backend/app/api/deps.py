from dataclasses import dataclass

from fastapi import Cookie, Depends, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import (
    ACCESS_TOKEN_TYPE,
    NATIVE_ACCESS_TOKEN_TYPE,
    bearer_token,
    decode_access_token,
    utcnow,
)
from app.db.database import get_db
from app.models import Session, User


@dataclass
class AuthContext:
    user: User
    session: Session


def _unauthorized(scheme: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Not authenticated",
        headers={"WWW-Authenticate": scheme},
    )


async def get_auth_context(
    request: Request,
    parley_access: str | None = Cookie(default=None),
    db: AsyncSession = Depends(get_db),
) -> AuthContext:
    # One credential per request. Any Authorization header selects the Bearer
    # path and the cookies are ignored, so a bad header never falls back to a
    # browser's ambient cookie.
    authorization = request.headers.getlist("authorization")
    if authorization:
        scheme = "Bearer"
        token = bearer_token(authorization)
        token_type = NATIVE_ACCESS_TOKEN_TYPE
    else:
        scheme = "Cookie"
        token = parley_access
        token_type = ACCESS_TOKEN_TYPE

    if not token:
        raise _unauthorized(scheme)

    payload = decode_access_token(token, token_type=token_type)
    if payload is None:
        raise _unauthorized(scheme)

    session = await db.get(Session, payload["sid"])
    if session is None or session.revoked or session.expires_at <= utcnow():
        raise _unauthorized(scheme)

    user = await db.get(User, payload["sub"])
    if user is None or session.user_id != user.id:
        raise _unauthorized(scheme)

    return AuthContext(user=user, session=session)


async def get_current_user(
    context: AuthContext = Depends(get_auth_context),
) -> User:
    return context.user
