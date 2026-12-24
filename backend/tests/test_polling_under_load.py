"""A reader who polls while many people send must be shown every message."""
import asyncio
import base64
import secrets

import httpx2 as httpx

from app.db.database import init_db
from app.main import app
from tests.support import bearer, make_username, message_payload

SENDERS, EACH = 12, 15


async def test_a_polling_reader_misses_nothing(monkeypatch):
    monkeypatch.setattr("app.core.rate_limit.register_limiter.max_events", 1000)
    await init_db()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="https://testserver", timeout=60) as client:

        async def register():
            name = make_username()
            key = lambda: base64.b64encode(secrets.token_bytes(32)).decode()  # noqa: E731
            answer = await client.post(
                "/api/v1/auth/native/register",
                json={"username": name, "authSecret": key(), "publicKey": key()},
            )
            assert answer.status_code == 201, answer.text
            return name, bearer(answer.json()["access_token"])

        reader, reader_headers = await register()
        senders = [(await register())[1] for _ in range(SENDERS)]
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
