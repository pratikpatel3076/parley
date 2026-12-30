"""The server must not run on tables that an older version made."""
import pytest
from sqlalchemy import text

from app.db.database import engine, init_db


async def _run(statement: str) -> None:
    async with engine.begin() as connection:
        await connection.execute(text(statement))


async def test_an_older_database_stops_the_server_and_says_why(live_database) -> None:
    await _run("ALTER TABLE messages RENAME COLUMN seq TO not_there_yet")
    try:
        with pytest.raises(RuntimeError) as exc_info:
            await init_db()
    finally:
        await _run("ALTER TABLE messages RENAME COLUMN not_there_yet TO seq")

    assert "messages.seq" in str(exc_info.value)
    assert "docs/DEPLOY.md" in str(exc_info.value)


async def test_starting_again_on_a_current_database_is_fine(live_database) -> None:
    await init_db()
