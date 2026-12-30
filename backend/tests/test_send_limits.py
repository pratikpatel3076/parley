"""One account cannot fill the database or somebody else's inbox."""
import asyncio
import base64
import secrets
from datetime import timedelta

import httpx2 as httpx
import pytest
from pydantic import ValidationError
from sqlalchemy import func, select, update

from app.core.config import Settings, settings
from app.core.security import utcnow
from app.main import app
from app.models import Message
from support import (
    auth_cookies,
    auth_headers,
    bearer,
    make_username,
    message_payload,
    register,
    run_statement,
    use_auth,
)

INBOX = "/api/v1/messages/inbox"
SENT = "/api/v1/messages/sent"


@pytest.fixture
def limits(monkeypatch):
    """Set the limits a test cares about and lift the others out of its way."""

    def set_limits(*, minute: int = 1000, day: int = 1000, inbox: int = 1000) -> None:
        monkeypatch.setattr(settings, "MAX_SENDS_PER_MINUTE", minute)
        monkeypatch.setattr(settings, "MAX_SENDS_PER_DAY", day)
        monkeypatch.setattr(settings, "MAX_UNDELIVERED_MESSAGES", inbox)

    return set_limits


@pytest.fixture
def person(client, monkeypatch):
    monkeypatch.setattr("app.core.rate_limit.register_limiter.max_events", 1000)

    def create() -> dict[str, str]:
        response, username, *_ = register(client)
        assert response.status_code == 201
        return {"username": username, "access": auth_cookies(client)[0]}

    return create


def _send(client, sender, recipient, payload=None):
    use_auth(client, sender["access"], None)
    return client.post(
        "/api/v1/messages",
        json=payload or message_payload(recipient["username"]),
        headers=auth_headers(),
    )


def _read(client, reader, path: str = INBOX, after: str | None = None) -> dict:
    use_auth(client, reader["access"], None)
    answer = client.get(path, params={"after": after} if after else {})
    assert answer.status_code == 200
    return answer.json()


def _open_the_app(client, reader) -> None:
    """Fetch every page, then poll once more, as the app does."""
    cursor = None
    while True:
        page = _read(client, reader, after=cursor)
        cursor = page["next_cursor"]
        if not page["messages"]:
            return


def _sent_moved_by(sender_messages: list[dict], delta: timedelta) -> None:
    run_statement(
        update(Message)
        .where(Message.id.in_([message["id"] for message in sender_messages]))
        .values(created_at=utcnow() + delta)
    )


def test_the_limits_people_get() -> None:
    assert settings.MAX_SENDS_PER_MINUTE == 30
    assert settings.MAX_SENDS_PER_DAY == 500
    assert settings.MAX_UNDELIVERED_MESSAGES == 500


@pytest.mark.parametrize(
    "name", ["MAX_SENDS_PER_MINUTE", "MAX_SENDS_PER_DAY", "MAX_UNDELIVERED_MESSAGES"]
)
def test_a_limit_below_one_is_rejected(monkeypatch, name: str) -> None:
    monkeypatch.setenv(name, "0")

    with pytest.raises(ValidationError, match=name):
        Settings(_env_file=None)


def test_too_many_in_a_minute_are_refused_and_not_stored(client, person, limits) -> None:
    limits(minute=3)
    alice, bob, carol = person(), person(), person()
    for _ in range(3):
        assert _send(client, alice, bob).status_code == 201

    refused = _send(client, alice, bob)

    assert refused.status_code == 429
    assert "too fast" in refused.json()["detail"]
    assert 1 <= int(refused.headers["retry-after"]) <= 60
    assert len(_read(client, alice, SENT)["messages"]) == 3
    # The limit is per person, not shared.
    assert _send(client, carol, bob).status_code == 201


def test_sending_works_again_after_the_minute(client, person, limits) -> None:
    limits(minute=2)
    alice, bob = person(), person()
    sent = [_send(client, alice, bob).json() for _ in range(2)]
    assert _send(client, alice, bob).status_code == 429

    _sent_moved_by(sent, timedelta(seconds=-61))

    assert _send(client, alice, bob).status_code == 201


def test_the_daily_limit_says_when_to_come_back(client, person, limits) -> None:
    limits(day=2)
    alice, bob = person(), person()
    sent = [_send(client, alice, bob).json() for _ in range(2)]
    _sent_moved_by(sent, timedelta(hours=-2))

    refused = _send(client, alice, bob)

    assert refused.status_code == 429
    assert "2 messages in 24 hours" in refused.json()["detail"]
    assert int(refused.headers["retry-after"]) == pytest.approx(22 * 3600, abs=60)

    _sent_moved_by(sent, timedelta(hours=-25))
    assert _send(client, alice, bob).status_code == 201


def test_a_clock_that_was_ahead_does_not_lock_anyone_out(client, person, limits) -> None:
    limits(minute=2, day=2)
    alice, bob = person(), person()
    sent = [_send(client, alice, bob).json() for _ in range(2)]
    _sent_moved_by(sent, timedelta(days=30))

    assert _send(client, alice, bob).status_code == 201


def test_a_full_inbox_refuses_everyone_until_it_is_fetched(client, person, limits) -> None:
    limits(inbox=3)
    alice, bob, carol, dave = person(), person(), person(), person()
    for sender in (alice, alice, carol):
        assert _send(client, sender, bob).status_code == 201

    refused = _send(client, carol, bob)

    assert refused.status_code == 429
    assert bob["username"] in refused.json()["detail"]
    # Nobody can say when they will open the app.
    assert "retry-after" not in refused.headers
    assert len(_read(client, carol, SENT)["messages"]) == 1
    assert _send(client, carol, dave).status_code == 201

    # None of these can be decrypted, so the app never acknowledges them. If
    # that kept them counted, one stranger could close an inbox for good.
    _open_the_app(client, bob)
    assert _send(client, carol, bob).status_code == 201


def test_only_fetching_the_inbox_makes_room(client, person, limits) -> None:
    limits(inbox=2)
    alice, bob = person(), person()
    in_bobs_inbox = [_send(client, alice, bob).json()["id"] for _ in range(2)]
    from_bob = _send(client, bob, alice).json()["id"]

    # The response to the first page may never have arrived.
    _read(client, bob)
    _read(client, bob, SENT, after=from_bob)
    _read(client, bob, INBOX, after=from_bob)
    # A sender cannot empty the inbox they are filling.
    _read(client, alice, SENT, after=in_bobs_inbox[-1])
    _read(client, alice, INBOX, after=in_bobs_inbox[-1])
    assert _send(client, alice, bob).status_code == 429

    _read(client, bob, INBOX, after=in_bobs_inbox[-1])
    assert _send(client, alice, bob).status_code == 201


def test_reading_history_again_does_not_fill_the_inbox(client, person, limits) -> None:
    limits(inbox=2)
    alice, bob = person(), person()
    first = _send(client, alice, bob).json()["id"]
    _send(client, alice, bob)
    _open_the_app(client, bob)

    # A reload starts from the beginning.
    _read(client, bob)
    _read(client, bob, after=first)

    assert _send(client, alice, bob).status_code == 201
    assert _send(client, alice, bob).status_code == 201
    assert _send(client, alice, bob).status_code == 429


def test_repeating_a_stored_send_is_never_refused(client, person, limits) -> None:
    limits(minute=1, day=1, inbox=1)
    alice, bob = person(), person()
    payload = message_payload(bob["username"])
    first = _send(client, alice, bob, payload)
    assert first.status_code == 201
    assert _send(client, alice, bob).status_code == 429

    again = _send(client, alice, bob, payload)

    assert again.status_code == 200
    assert again.json() == first.json()


async def _native_person(client) -> tuple[str, dict[str, str]]:
    name = make_username()
    key = lambda: base64.b64encode(secrets.token_bytes(32)).decode()  # noqa: E731
    answer = await client.post(
        "/api/v1/auth/native/register",
        json={"username": name, "authSecret": key(), "publicKey": key()},
    )
    assert answer.status_code == 201, answer.text
    return name, bearer(answer.json()["access_token"])


async def _stored(sender_headers, client) -> int:
    page = await client.get(SENT, headers=sender_headers)
    return len(page.json()["messages"])


async def test_sends_at_the_same_moment_cannot_slip_past_the_limit(live_database, limits) -> None:
    limits(minute=3)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://testserver", timeout=60) as client:
        (_, alice), (bob, _) = await _native_person(client), await _native_person(client)

        answers = await asyncio.gather(
            *(client.post("/api/v1/messages", json=message_payload(bob), headers=alice) for _ in range(12))
        )

        assert sorted(answer.status_code for answer in answers) == [201] * 3 + [429] * 9
        assert await _stored(alice, client) == 3


async def test_the_same_send_twice_at_once_is_stored_once(live_database, limits) -> None:
    # At the limit, the copy that comes second must still get the original.
    limits(minute=1, inbox=1)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://testserver", timeout=60) as client:
        (_, alice), (bob, _) = await _native_person(client), await _native_person(client)
        payload = message_payload(bob)

        answers = await asyncio.gather(
            *(client.post("/api/v1/messages", json=payload, headers=alice) for _ in range(8))
        )

        assert sorted(answer.status_code for answer in answers) == [200] * 7 + [201]
        assert len({answer.json()["id"] for answer in answers}) == 1
        assert await _stored(alice, client) == 1


def test_a_refused_send_leaves_nothing_behind(client, person, limits) -> None:
    limits(minute=1)
    alice, bob = person(), person()
    _send(client, alice, bob)
    count = select(func.count().label("rows")).select_from(Message)
    before = run_statement(count)

    assert _send(client, alice, bob).status_code == 429

    assert run_statement(count) == before
