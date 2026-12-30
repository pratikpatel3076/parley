import base64
import math
import uuid
from datetime import timedelta

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Response,
    status,
)
from sqlalchemy import Select, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import AuthContext, get_auth_context
from app.core.config import settings
from app.core.security import utcnow
from app.core.timeutils import iso_utc, to_naive_utc
from app.db.database import get_db
from app.models import Message, User
from app.schemas.message import MessageCreateRequest

router = APIRouter(prefix="/api/v1/messages", tags=["messages"])
PAGE_SIZE = 100
# Names the PostgreSQL lock that puts sends in order. Any fixed number works.
_SEND_LOCK = 7239


async def _cursor_seq(
    db: AsyncSession, mailbox: Select, cursor: str | None
) -> int:
    """Return the position of the message a cursor names, or 0 for the start.

    A cursor is the id of the last message on the previous page. It is looked
    up in the reader's own mailbox, so it says nothing about anyone else's. If
    the message is gone, reading starts again; clients skip what they have.
    """
    if not cursor:
        return 0
    try:
        message_id = str(uuid.UUID(cursor))
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid cursor",
        ) from None
    seq = await db.scalar(
        mailbox.with_only_columns(Message.seq).where(Message.id == message_id)
    )
    return seq or 0


async def _page(
    db: AsyncSession, mailbox: Select, seq: int, cursor: str | None
) -> dict[str, object]:
    messages = list(
        await db.scalars(
            mailbox.where(Message.seq > seq)
            .order_by(Message.seq)
            .limit(PAGE_SIZE)
        )
    )
    usernames = await _usernames(db, messages)
    return {
        "messages": [
            _message_payload(message, usernames) for message in messages
        ],
        "next_cursor": messages[-1].id if messages else cursor,
    }


async def _usernames(db: AsyncSession, messages: list[Message]) -> dict[str, str]:
    ids = {message.sender_id for message in messages}
    ids.update(message.recipient_id for message in messages)
    if not ids:
        return {}
    rows = await db.execute(select(User.id, User.username).where(User.id.in_(ids)))
    return dict(rows.all())


def _message_payload(
    message: Message,
    usernames: dict[str, str],
) -> dict[str, object]:
    return {
        "id": message.id,
        "sender": usernames.get(message.sender_id, "unknown"),
        "recipient": usernames.get(message.recipient_id, "unknown"),
        "client_message_id": message.client_message_id,
        "nonce": base64.b64encode(message.nonce).decode("ascii"),
        "ciphertext": base64.b64encode(message.ciphertext).decode("ascii"),
        "client_ts": iso_utc(message.client_ts),
        "created_at": iso_utc(message.created_at),
        "acked_at": iso_utc(message.acked_at) if message.acked_at else None,
    }


def _send_response(message: Message) -> dict[str, str]:
    return {
        "id": message.id,
        "client_message_id": message.client_message_id,
        "created_at": iso_utc(message.created_at),
    }


def _replay_or_conflict(
    existing: Message,
    *,
    recipient_id: str | None,
    nonce: bytes,
    ciphertext: bytes,
    response: Response,
) -> dict[str, str]:
    """Return the original message for a matching retry, else 409.

    The idempotency key is (sender_id, client_message_id). A retry only counts
    as the same send when the opaque payload is byte-for-byte identical, so a
    reused key with different data cannot silently overwrite or duplicate.
    """
    if (
        existing.recipient_id != recipient_id
        or existing.nonce != nonce
        or existing.ciphertext != ciphertext
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "client_message_id was already used with a different payload"
            ),
        )

    # The first send is 201; a replay of the same send is 200.
    response.status_code = status.HTTP_200_OK
    return _send_response(existing)


async def _wait_for_turn(db: AsyncSession) -> None:
    """Let one send at a time through, until this transaction ends.

    Messages are then numbered in the order they become visible. Otherwise a
    reader could see number 8, move on, and never be shown a slower number 7.
    It also keeps the limits below exact when sends arrive together.
    """
    if db.get_bind().dialect.name == "sqlite":
        # Take the write lock now. SQLite would only take it at the insert.
        await db.execute(text("BEGIN IMMEDIATE"))
    else:
        await db.execute(select(func.pg_advisory_xact_lock(_SEND_LOCK)))


async def _wait_until_below(
    db: AsyncSession, sender_id: str, limit: int, window: timedelta
) -> int:
    """Return the seconds until this sender is below a limit, or 0."""
    # The limit is reached if the message that many sends ago is still recent.
    sent_at = await db.scalar(
        select(Message.created_at)
        .where(Message.sender_id == sender_id)
        .order_by(Message.seq.desc())
        .offset(limit - 1)
        .limit(1)
    )
    if sent_at is None:
        return 0
    age = utcnow() - sent_at
    # A time in the future means the clock was corrected. Waiting for it to
    # come round again could take days, so do not count it.
    if not timedelta(0) <= age < window:
        return 0
    return math.ceil((window - age).total_seconds())


def _in_words(seconds: int) -> str:
    for size, unit in ((3600, "hour"), (60, "minute")):
        if seconds > size:
            return f"{math.ceil(seconds / size)} {unit}s"
    return f"{seconds} second{'' if seconds == 1 else 's'}"


async def _refusal(
    db: AsyncSession, sender_id: str, recipient_id: str, recipient: str
) -> HTTPException | None:
    """Return the error for a send that is over a limit, or None."""
    day, minute = settings.MAX_SENDS_PER_DAY, settings.MAX_SENDS_PER_MINUTE
    for limit, window, reason in (
        (day, timedelta(days=1), f"You can send {day} messages in 24 hours."),
        (minute, timedelta(minutes=1), "You are sending too fast."),
    ):
        wait = await _wait_until_below(db, sender_id, limit, window)
        if wait:
            return HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"{reason} Try again in {_in_words(wait)}.",
                headers={"Retry-After": str(wait)},
            )

    waiting = await db.scalar(
        select(func.count())
        .select_from(Message)
        .join(User, User.id == Message.recipient_id)
        .where(
            Message.recipient_id == recipient_id,
            Message.seq > User.inbox_fetched_seq,
        )
    )
    if waiting >= settings.MAX_UNDELIVERED_MESSAGES:
        return HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=(
                f"{recipient}'s inbox is full. "
                "Try again after they open Parley."
            ),
        )
    return None


@router.post("", status_code=status.HTTP_201_CREATED)
async def send_message(
    payload: MessageCreateRequest,
    response: Response,
    context: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str]:
    recipient = await db.scalar(
        select(User).where(User.username == payload.recipient)
    )
    nonce = base64.b64decode(payload.nonce, validate=True)
    ciphertext = base64.b64decode(payload.ciphertext, validate=True)

    same_send = select(Message).where(
        Message.sender_id == context.user.id,
        Message.client_message_id == payload.client_message_id,
    )
    existing = await db.scalar(same_send)
    if existing is not None:
        return _replay_or_conflict(
            existing,
            recipient_id=recipient.id if recipient is not None else None,
            nonce=nonce,
            ciphertext=ciphertext,
            response=response,
        )

    if recipient is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient not found",
        )
    if recipient.id == context.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot send a message to yourself",
        )

    await _wait_for_turn(db)
    # An identical request may have been stored while this one waited. It gets
    # the original back even if that message reached a limit.
    existing = await db.scalar(same_send)
    if existing is not None:
        await db.commit()
        return _replay_or_conflict(
            existing,
            recipient_id=recipient.id,
            nonce=nonce,
            ciphertext=ciphertext,
            response=response,
        )
    refusal = await _refusal(
        db, context.user.id, recipient.id, recipient.username
    )
    if refusal is not None:
        # End the turn here, not after the response has been sent.
        await db.rollback()
        raise refusal

    message = Message(
        sender_id=context.user.id,
        client_message_id=payload.client_message_id,
        recipient_id=recipient.id,
        nonce=nonce,
        ciphertext=ciphertext,
        client_ts=to_naive_utc(payload.client_ts),
    )
    db.add(message)
    await db.commit()
    return _send_response(message)


@router.get("/inbox")
async def inbox(
    after: str | None = Query(default=None),
    context: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    user = context.user
    mailbox = select(Message).where(Message.recipient_id == user.id)
    seq = await _cursor_seq(db, mailbox, after)
    if seq > user.inbox_fetched_seq:
        # Asking for what comes next shows that everything before it arrived.
        # Only that makes room in a full inbox: an app never acknowledges a
        # message it cannot decrypt, so junk could close an inbox for good.
        await db.execute(
            update(User)
            .where(User.id == user.id, User.inbox_fetched_seq < seq)
            .values(inbox_fetched_seq=seq)
        )
        await db.commit()
    return await _page(db, mailbox, seq, after)


@router.get("/sent")
async def sent(
    after: str | None = Query(default=None),
    context: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> dict[str, object]:
    mailbox = select(Message).where(Message.sender_id == context.user.id)
    seq = await _cursor_seq(db, mailbox, after)
    return await _page(db, mailbox, seq, after)


@router.post("/{message_id}/ack")
async def acknowledge_message(
    message_id: str,
    context: AuthContext = Depends(get_auth_context),
    db: AsyncSession = Depends(get_db),
) -> dict[str, str | None]:
    try:
        uuid.UUID(message_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found",
        ) from None

    message = await db.scalar(select(Message).where(Message.id == message_id))
    if message is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found",
        )
    if message.recipient_id != context.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the recipient can acknowledge this message",
        )

    if message.acked_at is None:
        message.acked_at = utcnow()
        await db.commit()

    return {
        "id": message.id,
        "acked_at": iso_utc(message.acked_at) if message.acked_at else None,
    }
