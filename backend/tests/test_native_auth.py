import sqlite3
from datetime import datetime

import jwt
import pytest
from fastapi.testclient import TestClient

from app.api.routes.auth import NATIVE_AUTH_PATHS
from app.core.config import settings
from app.main import app
from support import (
    NATIVE_AUTH,
    TEST_DB,
    TEST_ORIGIN,
    auth_cookies,
    auth_headers,
    bearer,
    login,
    make_username,
    native_login,
    native_register,
    random_b64,
    register,
    use_auth,
)

INBOX = "/api/v1/messages/inbox"
TOKEN_KEYS = {"access_token", "refresh_token", "token_type", "expires_in"}
ROOT_PATH = "/parley"


def _claims(token: str) -> dict:
    return jwt.decode(token, settings.SECRET_KEY, algorithms=["HS256"])


def _sessions(user_id: str) -> dict[str, str | None]:
    connection = sqlite3.connect(TEST_DB)
    try:
        rows = connection.execute(
            "SELECT id, revoked_reason FROM sessions WHERE user_id = ?", (user_id,)
        ).fetchall()
    finally:
        connection.close()
    return dict(rows)


def _expire(session_id: str) -> None:
    past = datetime(2000, 1, 1).strftime("%Y-%m-%d %H:%M:%S.%f")
    connection = sqlite3.connect(TEST_DB)
    try:
        connection.execute(
            "UPDATE sessions SET expires_at = ? WHERE id = ?", (past, session_id)
        )
        connection.commit()
    finally:
        connection.close()


def _refresh(client, token: str):
    return client.post(f"{NATIVE_AUTH}/refresh", json={"refresh_token": token})


def _assert_no_cookies(response, client) -> None:
    assert response.headers.get_list("set-cookie") == []
    assert len(client.cookies.jar) == 0


def test_native_register_returns_tokens_and_sets_no_cookies(client) -> None:
    response, username, _, public_key = native_register(client)

    assert response.status_code == 201
    body = response.json()
    assert set(body) == {"user"} | TOKEN_KEYS
    assert body["user"]["username"] == username
    assert body["user"]["public_key"] == public_key
    assert body["token_type"] == "bearer"
    assert body["expires_in"] == settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60
    assert _claims(body["access_token"])["typ"] == "native_access"
    assert response.headers["cache-control"] == "no-store"
    assert "origin" not in {name.lower() for name in response.request.headers}
    _assert_no_cookies(response, client)
    assert client.get(INBOX, headers=bearer(body["access_token"])).status_code == 200


def test_native_register_rejects_a_taken_username(client) -> None:
    _, username, *_ = native_register(client)

    again, *_ = native_register(client, username=username)

    assert again.status_code == 409
    assert again.json() == {"detail": "Username is already taken"}


def test_native_register_validates_without_echoing_secrets(client) -> None:
    secret = "not-base64-" + random_b64(8)

    response, *_ = native_register(client, username="Bad Name", auth_secret=secret)

    assert response.status_code == 422
    assert secret not in response.text


def test_native_login_returns_tokens_and_sets_no_cookies(client) -> None:
    _, username, auth_secret, _ = native_register(client)

    response = native_login(client, username, auth_secret)

    assert response.status_code == 200
    assert set(response.json()) == {"user"} | TOKEN_KEYS
    assert response.json()["user"]["username"] == username
    _assert_no_cookies(response, client)


def test_native_login_rejects_like_the_web_login(client) -> None:
    _, username, _, _ = native_register(client)

    wrong = native_login(client, username, random_b64(32))
    unknown = native_login(client, make_username(), random_b64(32))

    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json() == {"detail": "Invalid credentials"}


def test_native_and_web_login_share_one_rate_limit(client) -> None:
    _, username, _, _ = native_register(client)

    assert native_login(client, username, random_b64(32)).status_code == 401
    assert login(client, username, random_b64(32)).status_code == 401
    assert native_login(client, username, random_b64(32)).status_code == 401
    limited = login(client, username, random_b64(32))

    assert limited.status_code == 429


def test_native_and_web_register_share_one_rate_limit(client) -> None:
    assert native_register(client)[0].status_code == 201
    assert register(client)[0].status_code == 201
    assert native_register(client)[0].status_code == 201

    assert native_register(client)[0].status_code == 429


def test_native_refresh_rotates_the_pair(client) -> None:
    body = native_register(client)[0].json()

    rotated = _refresh(client, body["refresh_token"])

    assert rotated.status_code == 200
    pair = rotated.json()
    assert set(pair) == TOKEN_KEYS
    assert pair["refresh_token"] != body["refresh_token"]
    assert _claims(pair["access_token"])["typ"] == "native_access"
    assert _claims(pair["access_token"])["sid"] != _claims(body["access_token"])["sid"]
    _assert_no_cookies(rotated, client)
    assert client.get(INBOX, headers=bearer(pair["access_token"])).status_code == 200
    assert client.get(INBOX, headers=bearer(body["access_token"])).status_code == 401


def test_native_refresh_replay_within_grace_keeps_the_replacement(client) -> None:
    body = native_register(client)[0].json()
    pair = _refresh(client, body["refresh_token"]).json()

    replay = _refresh(client, body["refresh_token"])

    assert replay.status_code == 401
    assert replay.json() == {"detail": "Invalid refresh token"}
    assert client.get(INBOX, headers=bearer(pair["access_token"])).status_code == 200
    assert _refresh(client, pair["refresh_token"]).status_code == 200


def test_native_refresh_replay_after_grace_revokes_every_session(
    client, monkeypatch
) -> None:
    response, username, auth_secret, _ = native_register(client)
    first = response.json()
    second = native_login(client, username, auth_secret).json()
    assert login(client, username, auth_secret).status_code == 200
    web_access, web_refresh = auth_cookies(client)
    client.cookies.clear()
    user_id = _claims(first["access_token"])["sub"]

    rotated = _refresh(client, first["refresh_token"]).json()
    monkeypatch.setattr(settings, "REFRESH_REUSE_GRACE_SECONDS", 0)
    replay = _refresh(client, first["refresh_token"])

    assert replay.status_code == 401
    reasons = _sessions(user_id)
    assert reasons.pop(_claims(first["access_token"])["sid"]) == "rotated"
    assert len(reasons) == 3
    assert set(reasons.values()) == {"reuse_detected"}
    for token in (rotated["access_token"], second["access_token"]):
        assert client.get(INBOX, headers=bearer(token)).status_code == 401
    use_auth(client, web_access, web_refresh)
    assert client.get(INBOX).status_code == 401


@pytest.mark.parametrize(
    "body",
    [None, {}, {"refresh_token": ""}, {"refresh_token": "x" * 129}, {"refresh_token": 7}],
)
def test_native_refresh_validates_the_body(client, body) -> None:
    response = client.post(f"{NATIVE_AUTH}/refresh", json=body)

    assert response.status_code == 422


def test_native_refresh_rejects_bad_tokens_without_touching_cookies(client) -> None:
    register(client)  # web cookies in the jar: a native rejection must leave them
    unknown = _refresh(client, random_b64(32))
    body = native_register(client)[0].json()
    _expire(_claims(body["access_token"])["sid"])
    expired = _refresh(client, body["refresh_token"])

    for response in (unknown, expired):
        assert response.status_code == 401
        assert response.json() == {"detail": "Invalid refresh token"}
        assert response.headers.get_list("set-cookie") == []
    assert _sessions(_claims(body["access_token"])["sub"]) == {
        _claims(body["access_token"])["sid"]: "expired"
    }


def test_native_logout_revokes_the_session(client) -> None:
    body = native_register(client)[0].json()

    response = client.post(
        f"{NATIVE_AUTH}/logout",
        json={"refresh_token": body["refresh_token"]},
        headers=bearer(body["access_token"]),
    )

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    _assert_no_cookies(response, client)
    assert client.get(INBOX, headers=bearer(body["access_token"])).status_code == 401
    assert _refresh(client, body["refresh_token"]).status_code == 401


def test_native_logout_with_only_a_refresh_token_revokes_it(client) -> None:
    body = native_register(client)[0].json()

    client.post(f"{NATIVE_AUTH}/logout", json={"refresh_token": body["refresh_token"]})

    assert client.get(INBOX, headers=bearer(body["access_token"])).status_code == 401


def test_native_logout_with_only_a_bearer_token_revokes_it(client) -> None:
    body = native_register(client)[0].json()

    client.post(f"{NATIVE_AUTH}/logout", headers=bearer(body["access_token"]))

    assert _refresh(client, body["refresh_token"]).status_code == 401


@pytest.mark.parametrize(
    ("headers", "body"),
    [
        ({}, None),
        ({}, {}),
        ({"Authorization": "Bearer not-a-token"}, {"refresh_token": "unknown"}),
    ],
)
def test_native_logout_is_idempotent(client, headers, body) -> None:
    response = client.post(f"{NATIVE_AUTH}/logout", json=body, headers=headers)

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_native_logout_does_not_accept_a_cookie_token(client) -> None:
    register(client)
    access, refresh = auth_cookies(client)
    client.cookies.clear()

    client.post(f"{NATIVE_AUTH}/logout", headers=bearer(access))

    use_auth(client, access, refresh)
    assert client.get(INBOX).status_code == 200


def test_native_logout_ignores_browser_cookies(client) -> None:
    register(client)  # the client now holds a live web session

    response = client.post(f"{NATIVE_AUTH}/logout")

    assert response.status_code == 200
    assert response.headers.get_list("set-cookie") == []
    assert client.get(INBOX).status_code == 200


def test_the_origin_exemption_lists_exactly_the_native_routes() -> None:
    # FastAPI 0.166 keeps included routers wrapped in app.routes, so read the
    # routing table through the OpenAPI document instead.
    posts = {
        path
        for path, operations in app.openapi()["paths"].items()
        if "post" in operations
    }

    assert NATIVE_AUTH_PATHS == {
        "/api/v1/auth/native/register",
        "/api/v1/auth/native/login",
        "/api/v1/auth/native/refresh",
        "/api/v1/auth/native/logout",
    }
    assert NATIVE_AUTH_PATHS <= posts


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/auth/native/register/",
        "/api/v1/auth/native/",
        "/api/v1/auth/native/registerx",
        "/api/v1/auth/nativex/login",
        "/api/v1/auth/register",
        "/api/v1/auth/login",
        "/api/v1/auth/refresh",
        "/api/v1/auth/logout",
    ],
)
def test_origin_exemption_matches_native_paths_exactly(client, path) -> None:
    response = client.post(path, json={})

    assert response.status_code == 403
    assert response.json() == {"detail": "Origin not allowed"}


@pytest.mark.parametrize("name", ["register", "login", "refresh", "logout"])
def test_native_paths_still_reject_a_disallowed_origin(client, name) -> None:
    response = client.post(
        f"{NATIVE_AUTH}/{name}", json={}, headers={"Origin": "https://evil.example"}
    )

    assert response.status_code == 403


def test_native_paths_accept_the_allowed_origin(client) -> None:
    response, *_ = native_register(client, headers=auth_headers(TEST_ORIGIN))

    assert response.status_code == 201


@pytest.fixture
def rooted_client():
    """The app behind a path prefix, as `uvicorn --root-path /parley` serves it.

    The router matches each path with the root path removed, so the Origin rule
    and the no-store header have to look at that same path.
    """
    with TestClient(app, base_url=TEST_ORIGIN, root_path=ROOT_PATH) as test_client:
        yield test_client


def test_native_sign_in_works_under_a_root_path(rooted_client) -> None:
    response = rooted_client.post(
        f"{ROOT_PATH}{NATIVE_AUTH}/register",
        json={
            "username": make_username(),
            "authSecret": random_b64(32),
            "publicKey": random_b64(32),
        },
    )

    assert response.status_code == 201
    assert TOKEN_KEYS <= response.json().keys()
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.parametrize("name", ["register", "login", "refresh", "logout"])
def test_a_root_path_does_not_exempt_the_cookie_auth_routes(
    rooted_client, name
) -> None:
    register(rooted_client)
    access, refresh = auth_cookies(rooted_client)
    rooted_client.cookies.clear()

    response = rooted_client.post(
        f"{ROOT_PATH}/api/v1/auth/{name}",
        json={},
        headers={
            "Authorization": "Bearer x",
            "Cookie": f"parley_access={access}; parley_refresh={refresh}",
        },
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Origin not allowed"}
    assert response.headers.get_list("set-cookie") == []
