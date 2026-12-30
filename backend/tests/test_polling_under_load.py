"""A reader who polls while many people send must be shown every message."""
import asyncio
import base64
import secrets

import httpx2 as httpx
from sqlalchemy.ext.asyncio import AsyncSession

from app.main import app
from app.models import Message
from tests.support import bearer, make_username, message_payload

SENDERS, EACH = 12, 15


def _client() -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app)
    return httpx.AsyncClient(transport=transport, base_url="https://testserver", timeout=60)


async def _register(client) -> tuple[str, dict[str, str]]:
    name = make_username()
    key = lambda: base64.b64encode(secrets.token_bytes(32)).decode()  # noqa: E731
    answer = await client.post(
        "/api/v1/auth/native/register",
        json={"username": name, "authSecret": key(), "publicKey": key()},
    )
    assert answer.status_code == 201, answer.text
    return name, bearer(answer.json()["access_token"])


async def test_a_reader_is_shown_a_message_that_was_slow_to_store(live_database, monkeypatch):
    """The first send gets its number, then stalls while a second one comes in."""
    first_has_its_number = asyncio.Event()
    commit = AsyncSession.commit

    async def stall_the_first(self):
        if not first_has_its_number.is_set() and any(isinstance(row, Message) for row in self.new):
            await self.flush()
            first_has_its_number.set()
            await asyncio.sleep(0.5)
        await commit(self)

    async with _client() as client:
        reader, reader_headers = await _register(client)
        senders = [(await _register(client))[1] for _ in range(2)]
        monkeypatch.setattr(AsyncSession, "commit", stall_the_first)

        def send(headers):
            return asyncio.create_task(
                client.post("/api/v1/messages", json=message_payload(reader), headers=headers)
            )

        first = send(senders[0])
        await first_has_its_number.wait()
        sends = [first, send(senders[1])]

        cursor, seen, finished = None, [], False
        while not finished:
            finished = all(task.done() for task in sends)
            params = {"after": cursor} if cursor else {}
            page = (await client.get("/api/v1/messages/inbox", params=params, headers=reader_headers)).json()
            seen.extend(message["id"] for message in page["messages"])
            cursor = page["next_cursor"]
            await asyncio.sleep(0.02)

    # Had the second overtaken the first, the reader would have moved past it.
    assert seen == [task.result().json()["id"] for task in sends]


async def test_a_polling_reader_misses_nothing(live_database, monkeypatch):
    monkeypatch.setattr("app.core.rate_limit.register_limiter.max_events", 1000)
    async with _client() as client:
        reader, reader_headers = await _register(client)
        senders = [(await _register(client))[1] for _ in range(SENDERS)]
        sent, seen, all_sent = set(), [], False

        async def send(headers):
            for _ in range(EACH):
                answer = await client.post("/api/v1/messages", json=message_payload(reader), headers=headers)
                assert answer.status_code == 201, answer.text
                sent.add(answer.json()["id"])

        async def poll():
            cursor = None
            while True:
                last_round = all_sent
                while True:
                    params = {"after": cursor} if cursor else {}
                    page = (await client.get("/api/v1/messages/inbox", params=params, headers=reader_headers)).json()
                    seen.extend(message["id"] for message in page["messages"])
                    cursor = page["next_cursor"]
                    if len(page["messages"]) < 100:
                        break
                if last_round:
                    return

        polling = asyncio.create_task(poll())
        await asyncio.gather(*(send(headers) for headers in senders))
        all_sent = True
        await polling

    assert len(sent) == SENDERS * EACH
    assert len(sent - set(seen)) == 0, "messages the reader was never shown"
    assert len(seen) == len(set(seen)), "messages shown twice"
