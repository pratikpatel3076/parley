import base64
from datetime import timedelta
from uuid import uuid1, uuid4

import pytest
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.security import utcnow
from app.models import Message
from support import (
    auth_cookies,
    auth_headers,
    b64,
    message_payload,
    register,
    run_statement,
    stored_bytes,
    use_auth,
)


def _register(client):
    response, username, auth_secret, public_key = register(client)
    assert response.status_code == 201
    access, refresh = auth_cookies(client)
    assert access and refresh
    return {
        "username": username,
        "auth_secret": auth_secret,
        "public_key": public_key,
        "access": access,
        "refresh": refresh,
    }


def _as(client, user) -> None:
    use_auth(client, user["access"], user["refresh"])


def _send(client, recipient: str, **kwargs):
    return client.post(
        "/api/v1/messages",
        json=message_payload(recipient, **kwargs),
        headers=auth_headers(),
    )


def test_opaque_message_roundtrip_and_isolation(client) -> None:
    alice = _register(client)
    bob = _register(client)

    _as(client, alice)
    marker = b"opaque \x00\x01\xff marker, not base64 or JSON"
    payload = message_payload(bob["username"], marker=marker)
    sent_response = client.post(
        "/api/v1/messages",
        json=payload,
        headers=auth_headers(),
    )

    assert sent_response.status_code == 201
    message_id = sent_response.json()["id"]

    sent = client.get("/api/v1/messages/sent")
    assert sent.status_code == 200
    sent_messages = sent.json()["messages"]
    assert [message["id"] for message in sent_messages] == [message_id]
    assert sent_messages[0]["ciphertext"] == payload["ciphertext"]
    assert base64.b64decode(sent_messages[0]["ciphertext"]) == marker

    # Alice cannot read a message addressed to Bob, even as its sender.
    assert client.get("/api/v1/messages/inbox").json()["messages"] == []

    _as(client, bob)
    inbox = client.get("/api/v1/messages/inbox")
    assert inbox.status_code == 200
    inbox_messages = inbox.json()["messages"]
    assert len(inbox_messages) == 1
    stored = inbox_messages[0]
    assert stored["id"] == message_id
    assert stored["sender"] == alice["username"]
    assert stored["recipient"] == bob["username"]
    assert stored["nonce"] == payload["nonce"]
    assert stored["ciphertext"] == payload["ciphertext"]
    assert base64.b64decode(stored["ciphertext"]) == marker
    assert stored["acked_at"] is None

    # Bob's sent box contains none of Alice's messages.
    assert client.get("/api/v1/messages/sent").json()["messages"] == []


def test_only_the_recipient_can_acknowledge(client) -> None:
    alice = _register(client)
    bob = _register(client)

    _as(client, alice)
    sent_response = _send(client, bob["username"])
    assert sent_response.status_code == 201
    message_id = sent_response.json()["id"]

    sender_ack = client.post(
        f"/api/v1/messages/{message_id}/ack",
        headers=auth_headers(),
    )
    assert sender_ack.status_code == 403

    carol = _register(client)
    _as(client, carol)
    third_party_ack = client.post(
        f"/api/v1/messages/{message_id}/ack",
        headers=auth_headers(),
    )
    assert third_party_ack.status_code == 403

    _as(client, bob)
    first_ack = client.post(
        f"/api/v1/messages/{message_id}/ack",
        headers=auth_headers(),
    )
    assert first_ack.status_code == 200
    assert first_ack.json()["id"] == message_id
    assert first_ack.json()["acked_at"] is not None

    second_ack = client.post(
        f"/api/v1/messages/{message_id}/ack",
        headers=auth_headers(),
    )
    assert second_ack.status_code == 200
    assert second_ack.json()["acked_at"] == first_ack.json()["acked_at"]


def test_ack_unknown_message_returns_404(client) -> None:
    _register(client)

    response = client.post(
        "/api/v1/messages/00000000-0000-4000-8000-000000000000/ack",
        headers=auth_headers(),
    )

    assert response.status_code == 404


def test_ciphertext_size_boundary(client) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)

    at_limit = _send(client, bob["username"], marker=b"x" * 65_536)
    assert at_limit.status_code == 201

    too_big = _send(client, bob["username"], marker=b"x" * 65_537)
    assert too_big.status_code == 422
    # The validation error must not echo the rejected body.
    assert "x" * 100 not in too_big.text
    assert len(too_big.text) < 1_000


@pytest.mark.parametrize("nonce_size", [0, 23, 25, 32])
def test_wrong_length_nonce_rejected(client, nonce_size: int) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)

    response = _send(client, bob["username"], nonce=b"n" * nonce_size)

    assert response.status_code == 422


def test_invalid_base64_rejected(client) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)

    bad_nonce = message_payload(bob["username"])
    bad_nonce["nonce"] = "!!!! not base64 !!!!"
    assert (
        client.post(
            "/api/v1/messages",
            json=bad_nonce,
            headers=auth_headers(),
        ).status_code
        == 422
    )

    bad_ciphertext = message_payload(bob["username"])
    bad_ciphertext["ciphertext"] = "!!!! not base64 !!!!"
    assert (
        client.post(
            "/api/v1/messages",
            json=bad_ciphertext,
            headers=auth_headers(),
        ).status_code
        == 422
    )


def test_recipient_must_exist_and_differ_from_sender(client) -> None:
    alice = _register(client)
    _as(client, alice)

    unknown = _send(client, "missing_user_123")
    assert unknown.status_code == 404

    self_send = _send(client, alice["username"])
    assert self_send.status_code == 400


def test_cursor_pagination_returns_100_per_page(client, monkeypatch) -> None:
    monkeypatch.setattr(settings, "MAX_SENDS_PER_MINUTE", 1000)
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)

    for _ in range(101):
        assert _send(client, bob["username"]).status_code == 201

    _as(client, bob)
    first_page = client.get("/api/v1/messages/inbox")
    assert first_page.status_code == 200
    first_body = first_page.json()
    assert len(first_body["messages"]) == 100
    assert first_body["next_cursor"]

    second_page = client.get(
        "/api/v1/messages/inbox",
        params={"after": first_body["next_cursor"]},
    )
    assert second_page.status_code == 200
    second_body = second_page.json()
    assert len(second_body["messages"]) == 1

    all_ids = [message["id"] for message in first_body["messages"]]
    all_ids += [message["id"] for message in second_body["messages"]]
    assert len(set(all_ids)) == 101

    exhausted = client.get(
        "/api/v1/messages/inbox",
        params={"after": second_body["next_cursor"]},
    )
    assert exhausted.status_code == 200
    assert exhausted.json()["messages"] == []
    assert exhausted.json()["next_cursor"] == second_body["next_cursor"]


def _inbox(client, reader, after: str | None = None) -> dict:
    _as(client, reader)
    page = client.get(
        "/api/v1/messages/inbox", params={"after": after} if after else {}
    )
    assert page.status_code == 200
    return page.json()


def test_a_message_sent_after_the_clock_moved_back_is_still_shown(client) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)
    early = _send(client, bob["username"]).json()["id"]
    cursor = _inbox(client, bob)["next_cursor"]

    _as(client, alice)
    late = _send(client, bob["username"]).json()["id"]
    run_statement(
        update(Message)
        .where(Message.id == late)
        .values(created_at=utcnow() - timedelta(days=1))
    )

    page = _inbox(client, bob, cursor)
    assert [message["id"] for message in page["messages"]] == [late]
    # Pages follow the order of storing, or a long history would lose some.
    everything = _inbox(client, bob)["messages"]
    assert [message["id"] for message in everything] == [early, late]


def test_the_cursor_does_not_reveal_how_busy_the_server_is(client) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)
    sent = _send(client, bob["username"]).json()["id"]

    # A running number would tell every user how many messages others sent.
    page = _inbox(client, bob)
    assert page["next_cursor"] == sent
    assert "seq" not in page["messages"][0]


def test_a_cursor_that_is_not_yours_starts_from_the_beginning(client) -> None:
    alice = _register(client)
    bob = _register(client)
    carol = _register(client)
    _as(client, alice)
    for_carol = _send(client, carol["username"]).json()["id"]
    for_bob = _send(client, bob["username"]).json()["id"]

    # The same happens when the message a cursor names has been deleted.
    for cursor in (for_bob, str(uuid4())):
        page = _inbox(client, carol, cursor)
        assert [message["id"] for message in page["messages"]] == [for_carol]


def test_invalid_cursor_rejected(client) -> None:
    _register(client)

    response = client.get(
        "/api/v1/messages/inbox",
        params={"after": "not-a-cursor"},
    )

    assert response.status_code == 400


def test_retrying_the_same_send_returns_the_original_message(client) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)

    client_message_id = str(uuid4())
    payload = message_payload(
        bob["username"],
        client_message_id=client_message_id,
    )

    first = client.post(
        "/api/v1/messages",
        json=payload,
        headers=auth_headers(),
    )
    assert first.status_code == 201
    message_id = first.json()["id"]
    assert first.json()["client_message_id"] == client_message_id

    retry = client.post(
        "/api/v1/messages",
        json=payload,
        headers=auth_headers(),
    )
    assert retry.status_code == 200
    assert retry.json()["id"] == message_id
    assert retry.json()["client_message_id"] == client_message_id

    sent = client.get("/api/v1/messages/sent").json()["messages"]
    assert len(sent) == 1
    assert sent[0]["id"] == message_id
    assert sent[0]["client_message_id"] == client_message_id

    _as(client, bob)
    inbox = client.get("/api/v1/messages/inbox").json()["messages"]
    assert len(inbox) == 1
    assert inbox[0]["id"] == message_id
    assert inbox[0]["client_message_id"] == client_message_id


@pytest.mark.parametrize("field", ["recipient", "nonce", "ciphertext"])
def test_reused_client_message_id_with_different_payload_is_409(
    client, field: str
) -> None:
    alice = _register(client)
    bob = _register(client)
    carol = _register(client)
    _as(client, alice)

    client_message_id = str(uuid4())
    payload = message_payload(
        bob["username"],
        client_message_id=client_message_id,
    )
    first = client.post(
        "/api/v1/messages",
        json=payload,
        headers=auth_headers(),
    )
    assert first.status_code == 201

    conflicting = dict(payload)
    if field == "recipient":
        conflicting["recipient"] = carol["username"]
    elif field == "nonce":
        conflicting["nonce"] = b64(b"n" * 24)
    else:
        conflicting["ciphertext"] = b64(b"different-ciphertext")

    response = client.post(
        "/api/v1/messages",
        json=conflicting,
        headers=auth_headers(),
    )
    assert response.status_code == 409

    sent = client.get("/api/v1/messages/sent").json()["messages"]
    assert len(sent) == 1
    assert sent[0]["id"] == first.json()["id"]


def test_different_senders_may_reuse_the_same_client_message_id(
    client,
) -> None:
    alice = _register(client)
    bob = _register(client)
    carol = _register(client)
    client_message_id = str(uuid4())

    _as(client, alice)
    first = _send(
        client,
        carol["username"],
        client_message_id=client_message_id,
    )
    assert first.status_code == 201

    _as(client, bob)
    second = _send(
        client,
        carol["username"],
        client_message_id=client_message_id,
    )
    assert second.status_code == 201
    assert second.json()["id"] != first.json()["id"]

    _as(client, carol)
    inbox = client.get("/api/v1/messages/inbox").json()["messages"]
    assert len(inbox) == 2
    assert {message["client_message_id"] for message in inbox} == {
        client_message_id
    }


@pytest.mark.parametrize(
    "client_message_id",
    [
        "not-a-uuid",
        str(uuid1()),
        str(uuid4()).upper(),
        "{" + str(uuid4()) + "}",
        "",
    ],
)
def test_invalid_client_message_id_is_rejected(
    client, client_message_id: str
) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)

    response = _send(
        client,
        bob["username"],
        client_message_id=client_message_id,
    )

    assert response.status_code == 422


def test_missing_client_message_id_is_rejected(client) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)

    payload = message_payload(bob["username"])
    del payload["client_message_id"]

    response = client.post(
        "/api/v1/messages",
        json=payload,
        headers=auth_headers(),
    )

    assert response.status_code == 422


def test_database_never_stores_raw_password_or_auth_secret(client) -> None:
    password_marker = "correct-horse-battery-staple-MARKER-9f3a"
    raw_auth_secret = b"auth-secret-marker-0123456789abc"
    assert len(raw_auth_secret) == 32
    auth_secret = b64(raw_auth_secret)

    registered, username, _, _ = register(
        client,
        auth_secret=auth_secret,
    )
    assert registered.status_code == 201
    access, refresh = auth_cookies(client)

    bob = _register(client)
    use_auth(client, access, refresh)
    ciphertext_marker = b"RAW-CIPHERTEXT-MARKER-9f3a"
    sent_response = _send(client, bob["username"], marker=ciphertext_marker)
    assert sent_response.status_code == 201

    database_bytes = stored_bytes()

    # The password never reaches the server at all, and the server only stores
    # a bcrypt hash of the base64 authSecret text, never the text or raw bytes.
    assert password_marker.encode("utf-8") not in database_bytes
    assert auth_secret.encode("ascii") not in database_bytes
    assert raw_auth_secret not in database_bytes
    # The opaque ciphertext itself is stored verbatim.
    assert ciphertext_marker in database_bytes


def test_concurrent_duplicate_send_returns_the_original(client, monkeypatch) -> None:
    alice = _register(client)
    bob = _register(client)
    _as(client, alice)
    payload = message_payload(bob["username"])
    first = client.post("/api/v1/messages", json=payload, headers=auth_headers())
    assert first.status_code == 201

    # Hide the existing row from the first lookup, as when two identical
    # requests both miss it and one then waits for the other to finish.
    original = AsyncSession.scalar
    hidden = []

    async def scalar(self, statement, *args, **kwargs):
        if not hidden and "FROM messages" in str(statement):
            hidden.append(True)
            return None
        return await original(self, statement, *args, **kwargs)

    monkeypatch.setattr(AsyncSession, "scalar", scalar)
    retry = client.post("/api/v1/messages", json=payload, headers=auth_headers())

    assert retry.status_code == 200
    assert retry.json() == first.json()


def test_out_of_range_timestamps_and_old_cursors_are_rejected(client) -> None:
    _register(client)
    bob = _register(client)

    sent = _send(client, bob["username"], client_ts="0001-01-01T00:00:00+01:00")
    assert sent.status_code == 422

    cursor = base64.urlsafe_b64encode(
        f"0001-01-01T00:00:00+01:00|{uuid4()}".encode()
    ).decode().rstrip("=")
    page = client.get(f"/api/v1/messages/inbox?after={cursor}")
    assert page.status_code == 400
