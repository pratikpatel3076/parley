from datetime import datetime
from uuid import uuid4

from sqlalchemy import (
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.database import Base
from app.core.security import utcnow


def _uuid() -> str:
    return str(uuid4())


class User(Base):
    __tablename__ = "users"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    username: Mapped[str] = mapped_column(
        String(32), unique=True, index=True, nullable=False
    )
    auth_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    public_key: Mapped[bytes] = mapped_column(LargeBinary(32), nullable=False)
    # The newest inbox message this user's app has fetched (Message.seq).
    # Messages after it count towards MAX_UNDELIVERED_MESSAGES.
    inbox_fetched_seq: Mapped[int] = mapped_column(
        BigInteger, default=0, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, nullable=False
    )


class Session(Base):
    __tablename__ = "sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    refresh_token_hash: Mapped[bytes] = mapped_column(
        LargeBinary(32), unique=True, index=True, nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, nullable=False
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # revoked_reason is one of: rotated, logout, reuse_detected, expired,
    # user_deleted. It stays NULL while the session is active.
    revoked_reason: Mapped[str | None] = mapped_column(
        String(32), nullable=True
    )
    rotated_at: Mapped[datetime | None] = mapped_column(
        DateTime, nullable=True
    )


class Message(Base):
    __tablename__ = "messages"
    __table_args__ = (
        UniqueConstraint(
            "sender_id",
            "client_message_id",
            name="uq_messages_sender_client_message_id",
        ),
        Index("ix_messages_recipient_seq", "recipient_id", "seq"),
        Index("ix_messages_sender_seq", "sender_id", "seq"),
        # Never hand out the number of a deleted message again.
        {"sqlite_autoincrement": True},
    )

    # The order messages were stored in, which is what readers page through.
    # Never send it to a client: it counts every message on the server, so it
    # would show each user how much the others are writing.
    seq: Mapped[int] = mapped_column(
        # SQLite numbers rows by itself only in an INTEGER primary key.
        BigInteger().with_variant(Integer, "sqlite"),
        primary_key=True,
        autoincrement=True,
    )
    id: Mapped[str] = mapped_column(
        String(36), unique=True, default=_uuid, nullable=False
    )
    sender_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    client_message_id: Mapped[str] = mapped_column(String(36), nullable=False)
    recipient_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    nonce: Mapped[bytes] = mapped_column(LargeBinary(24), nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    client_ts: Mapped[datetime] = mapped_column(DateTime, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime, default=utcnow, nullable=False
    )
    acked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
