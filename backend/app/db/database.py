import ssl
from collections.abc import AsyncGenerator

from sqlalchemy import URL, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import settings


def postgres_options(database_url: str) -> tuple[URL, dict]:
    """Turn a provider's connection string into what asyncpg accepts.

    Providers hand out libpq strings such as
    postgresql://user:pass@host/db?sslmode=require&channel_binding=require.
    asyncpg rejects those parameters. TLS always verifies the certificate and
    host name, which libpq's "require" does not; sslmode=disable, for a
    database on the same machine, is the only way to turn it off.
    """
    url = make_url(database_url)
    encrypted = url.query.get("sslmode") != "disable"
    return (
        url.set(drivername="postgresql+asyncpg").difference_update_query(
            ["sslmode", "channel_binding"]
        ),
        {"ssl": ssl.create_default_context() if encrypted else False},
    )


def build_engine(database_url: str, **options) -> AsyncEngine:
    # Never show SQL parameters, in logs or in errors: they can contain auth
    # material and ciphertext.
    options = {"echo": False, "hide_parameters": True, **options}
    if database_url.startswith("sqlite"):
        # SQLite needs a wait budget so a concurrent single-use rotation loses
        # cleanly on the conditional UPDATE instead of failing with "database
        # is locked".
        return create_async_engine(
            database_url, connect_args={"timeout": 5}, **options
        )
    url, connect_args = postgres_options(database_url)
    # A hosted database drops idle connections when it suspends. Test each one
    # before use, so the next request reconnects instead of failing.
    return create_async_engine(
        url, connect_args=connect_args, pool_pre_ping=True, **options
    )


engine = build_engine(settings.DATABASE_URL)
SessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


class Base(DeclarativeBase):
    """Declarative base for the Parley ORM models."""


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with SessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def init_db() -> None:
    """Create tables in an empty database.

    This is a scaffold convenience. Add reviewed migrations before the first
    schema change; do not grow this into a migration strategy.
    """
    # Importing the package registers the model classes on Base.metadata.
    import app.models  # noqa: F401

    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
