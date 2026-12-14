# Native sign-in (phase 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let a non-browser client sign in and call the API with Bearer tokens it
holds in memory, without changing the browser cookie flow or weakening the CSRF
defence.

**Architecture:** Four new routes under `/api/v1/auth/native/` return tokens in
JSON and never read or set cookies. `get_auth_context` accepts exactly one
credential: a single `Authorization: Bearer` header (cookies are then ignored) or
the existing `parley_access` cookie. Access tokens carry `typ` `access` (cookie)
or `native_access` (Bearer), so neither transport accepts the other's token. The
Origin middleware lets a state-changing request without `Origin` through only
when it carries a well-formed Bearer header or targets one of the four native
paths. Sign-up, sign-in, refresh rotation and logout share one code path between
the cookie and native routes. No schema change.

**Tech Stack:** FastAPI, SQLAlchemy 2 async, PyJWT, pytest with Starlette `TestClient`.

**Spec:** `docs/superpowers/specs/2026-12-14-mobile-app-design.md` (section "Phase 1: server").

## Global Constraints

- No database schema change (the app uses `create_all`; there are no migrations).
- Cookie routes keep their exact behaviour: status codes, bodies, `Set-Cookie`
  headers, and `WWW-Authenticate: Cookie`.
- Native responses never contain `Set-Cookie`, including rejections.
- Access token `typ`: `"access"` for cookies, `"native_access"` for Bearer.
- Bearer header: exactly one `Authorization` header matching
  `Bearer <token>`, scheme case-insensitive, one space, token
  `[A-Za-z0-9\-._~+/]+=*` (RFC 6750). Anything else is `401` with
  `WWW-Authenticate: Bearer`.
- Origin: when present it must match the allowlist exactly; when absent the request
  passes only with a well-formed Bearer header or an exact native auth path.
- Native register and login share the web rate-limit buckets
  (`register:<ip>`, `login:<ip>`).
- Token body: `{"access_token", "refresh_token", "token_type": "bearer",
  "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60}`.
- `refresh_token` request field: string, 1 to 128 characters.
- Error bodies: refresh rejection `401 {"detail": "Invalid refresh token"}`;
  login rejection `401 {"detail": "Invalid credentials"}`.
- CORS `allow_headers` stays `["Content-Type", "X-Requested-With"]`.
- Run tests with `backend/.venv/Scripts/python -m pytest` from `backend/`.
- Never commit. Every task ends with its changes left in the working tree.

## Review Focus

1. A request with a valid cookie **and** a bad `Authorization` header must be `401`,
   never authenticated by the cookie. Test: Task 1
   `test_an_authorization_header_disables_cookie_auth`.
2. A cross-site browser POST to a native path (Origin present, not allowed) must be
   `403`. Test: Task 2 `test_native_paths_still_reject_a_disallowed_origin`.
3. Near-miss paths without `Origin` (trailing slash, prefix look-alikes) must be
   `403`, not exempt. Test: Task 2 `test_origin_exemption_matches_native_paths_exactly`.
4. Header variants: lowercase `bearer` works; double space, extra parts, duplicate
   headers and `Basic` are `401`, and `Basic` or a malformed Bearer never skips
   the Origin check. Tests: Task 1 parser, end-to-end and Origin tests.
5. A rejected native refresh must not emit `Set-Cookie` (the cookie refresh clears
   cookies on rejection) and malformed bodies are `422`. Test: Task 2
   `test_native_refresh_rejects_bad_tokens_without_touching_cookies`.

---

### Task 1: Bearer credential and Origin rule for Bearer requests

**Files:**
- Modify: `backend/app/core/security.py`
- Modify: `backend/app/api/deps.py`
- Modify: `backend/app/main.py`
- Modify: `backend/tests/support.py`
- Modify: `backend/tests/test_auth.py` (one assertion added to `test_authorization_header_is_not_accepted`)
- Create: `backend/tests/test_bearer_auth.py`

**Interfaces:**
- Produces, in `app.core.security`:
  - `ACCESS_TOKEN_TYPE: Final = "access"`, `NATIVE_ACCESS_TOKEN_TYPE: Final = "native_access"`
  - `create_access_token(user_id: str, session_id: str, *, token_type: str = ACCESS_TOKEN_TYPE) -> str`
    (raises `ValueError` for any other `token_type`)
  - `decode_access_token(token: str, *, token_type: str = ACCESS_TOKEN_TYPE) -> dict[str, Any] | None`
    (raises `ValueError` for an unknown `token_type`; returns `None` when `typ` differs)
  - `bearer_token(values: list[str]) -> str | None`
- Produces, in `tests/support.py`: `bearer(access_token: str) -> dict[str, str]`

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_bearer_auth.py`

```python
from uuid import uuid4

import jwt
import pytest

from app.core.config import settings
from app.core.security import (
    NATIVE_ACCESS_TOKEN_TYPE,
    bearer_token,
    create_access_token,
    decode_access_token,
)
from support import (
    TEST_ORIGIN,
    auth_cookies,
    bearer,
    message_payload,
    register,
    use_auth,
)

INBOX = "/api/v1/messages/inbox"


def _native_token(client) -> tuple[str, str]:
    """Register over the cookie flow, then mint a native token for that session."""
    registered, username, *_ = register(client)
    assert registered.status_code == 201
    access, _ = auth_cookies(client)
    claims = jwt.decode(access, settings.SECRET_KEY, algorithms=["HS256"])
    client.cookies.clear()
    token = create_access_token(
        claims["sub"], claims["sid"], token_type=NATIVE_ACCESS_TOKEN_TYPE
    )
    return token, username


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (["Bearer abc.def-ghi_jkl~+/"], "abc.def-ghi_jkl~+/"),
        (["bearer abc"], "abc"),
        (["BEARER abc"], "abc"),
        (["Bearer abc=="], "abc=="),
        ([], None),
        (["Bearer"], None),
        (["Bearer "], None),
        (["Bearer  abc"], None),
        (["Bearer abc def"], None),
        (["Bearer abc=x"], None),
        (["Basic abc"], None),
        (["abc"], None),
        ([" Bearer abc"], None),
        (["Bearer abc", "Bearer abc"], None),
    ],
)
def test_bearer_token_accepts_exactly_one_rfc6750_header(values, expected) -> None:
    assert bearer_token(values) == expected


def test_access_tokens_are_bound_to_their_transport() -> None:
    cookie_token = create_access_token("user", "session")
    native_token = create_access_token(
        "user", "session", token_type=NATIVE_ACCESS_TOKEN_TYPE
    )

    assert decode_access_token(cookie_token)["typ"] == "access"
    assert decode_access_token(native_token) is None
    native_claims = decode_access_token(
        native_token, token_type=NATIVE_ACCESS_TOKEN_TYPE
    )
    assert native_claims["typ"] == "native_access"
    assert (
        decode_access_token(cookie_token, token_type=NATIVE_ACCESS_TOKEN_TYPE)
        is None
    )


def test_unknown_token_types_are_refused() -> None:
    with pytest.raises(ValueError):
        create_access_token("user", "session", token_type="refresh")
    with pytest.raises(ValueError):
        decode_access_token("token", token_type="refresh")


def test_bearer_token_reaches_every_endpoint_without_origin(client) -> None:
    alice_token, _ = _native_token(client)
    bob_token, bob = _native_token(client)

    key = client.get(f"/api/v1/users/{bob}/key", headers=bearer(alice_token))
    assert key.status_code == 200

    sent = client.post(
        "/api/v1/messages", json=message_payload(bob), headers=bearer(alice_token)
    )
    assert sent.status_code == 201
    assert "origin" not in {name.lower() for name in sent.request.headers}

    history = client.get("/api/v1/messages/sent", headers=bearer(alice_token))
    assert [row["id"] for row in history.json()["messages"]] == [sent.json()["id"]]

    inbox = client.get(INBOX, headers=bearer(bob_token))
    assert [row["id"] for row in inbox.json()["messages"]] == [sent.json()["id"]]

    acked = client.post(
        f"/api/v1/messages/{sent.json()['id']}/ack", headers=bearer(bob_token)
    )
    assert acked.status_code == 200


def test_a_cookie_token_sent_as_bearer_is_rejected(client) -> None:
    register(client)
    access, _ = auth_cookies(client)
    client.cookies.clear()

    response = client.get(INBOX, headers=bearer(access))

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_a_native_token_sent_as_cookie_is_rejected(client) -> None:
    token, _ = _native_token(client)
    use_auth(client, token, None)

    response = client.get(INBOX)

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Cookie"


def test_an_authorization_header_disables_cookie_auth(client) -> None:
    register(client)
    assert client.get(INBOX).status_code == 200

    for value in ("Bearer not-a-token", "Basic dXNlcjpwYXNz"):
        response = client.get(INBOX, headers={"Authorization": value})
        assert response.status_code == 401
        assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize(
    "template",
    ["Bearer  {t}", "Bearer {t} extra", "Token {t}", "{t}", "Bearer"],
)
def test_malformed_authorization_headers_are_rejected(client, template) -> None:
    token, _ = _native_token(client)

    response = client.get(INBOX, headers={"Authorization": template.format(t=token)})

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_the_bearer_scheme_is_case_insensitive(client) -> None:
    token, _ = _native_token(client)

    response = client.get(INBOX, headers={"Authorization": f"bearer {token}"})

    assert response.status_code == 200


def test_duplicate_authorization_headers_are_rejected(client) -> None:
    token, _ = _native_token(client)

    response = client.get(
        INBOX,
        headers=[("Authorization", f"Bearer {token}")] * 2,
    )

    assert response.status_code == 401


def test_bearer_with_a_disallowed_origin_is_rejected(client) -> None:
    token, _ = _native_token(client)
    _, bob = _native_token(client)

    response = client.post(
        "/api/v1/messages",
        json=message_payload(bob),
        headers={**bearer(token), "Origin": "https://evil.example"},
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Origin not allowed"}


def test_bearer_with_the_allowed_origin_is_accepted(client) -> None:
    token, _ = _native_token(client)
    _, bob = _native_token(client)

    response = client.post(
        "/api/v1/messages",
        json=message_payload(bob),
        headers={**bearer(token), "Origin": TEST_ORIGIN},
    )

    assert response.status_code == 201


@pytest.mark.parametrize(
    "value", ["Basic dXNlcjpwYXNz", "Bearer  two-spaces", "Bearer"]
)
def test_only_a_well_formed_bearer_skips_the_origin_check(client, value) -> None:
    register(client)  # the client now holds valid cookies

    response = client.post(
        f"/api/v1/messages/{uuid4()}/ack", headers={"Authorization": value}
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Origin not allowed"}


def test_cors_preflight_refuses_the_authorization_header(client) -> None:
    response = client.options(
        "/api/v1/messages",
        headers={
            "Origin": TEST_ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization, content-type",
        },
    )

    assert response.status_code == 400
    allowed = response.headers.get("access-control-allow-headers", "").lower()
    assert "authorization" not in allowed
```

Also add to `backend/tests/test_auth.py::test_authorization_header_is_not_accepted`
the line `assert response.headers["www-authenticate"] == "Bearer"`.

- [ ] **Step 2: Run the new tests and confirm they fail**

Run: `.venv/Scripts/python -m pytest tests/test_bearer_auth.py -q`
Expected: collection error `ImportError: cannot import name 'NATIVE_ACCESS_TOKEN_TYPE'`.

- [ ] **Step 3: Add `bearer` to `tests/support.py`**

`def bearer(access_token: str) -> dict[str, str]` returning `{"Authorization": f"Bearer {access_token}"}`.

- [ ] **Step 4: Token types and the Bearer parser in `app/core/security.py`**

Add `ACCESS_TOKEN_TYPE`, `NATIVE_ACCESS_TOKEN_TYPE` and the `token_type` keyword to
`create_access_token` / `decode_access_token` as in Interfaces; the JWT `typ`
claim carries the value, and decode compares it with `token_type`. Parser:

```python
_BEARER = re.compile(r"[Bb][Ee][Aa][Rr][Ee][Rr] ([A-Za-z0-9\-._~+/]+=*)")


def bearer_token(values: list[str]) -> str | None:
    """Return the token from exactly one well-formed Bearer header."""
    if len(values) != 1:
        return None
    match = _BEARER.fullmatch(values[0])
    return match.group(1) if match else None
```

- [ ] **Step 5: Accept either credential in `app/api/deps.py`**

`get_auth_context(request: Request, parley_access: str | None = Cookie(default=None), db: AsyncSession = Depends(get_db)) -> AuthContext`.
If `request.headers.getlist("authorization")` is non-empty, authenticate only with
`bearer_token(...)` decoded as `NATIVE_ACCESS_TOKEN_TYPE` and use scheme
`"Bearer"` in every `401`; otherwise keep the cookie path and scheme `"Cookie"`.
The session and user checks after decoding stay as they are.
`_unauthorized(scheme: str) -> HTTPException` sets `WWW-Authenticate` to `scheme`.

- [ ] **Step 6: Let Bearer requests skip a missing Origin in `app/main.py`**

Replace the inline check with `_origin_allowed(request: Request) -> bool`:

```python
def _origin_allowed(request: Request) -> bool:
    origin = request.headers.get("origin")
    if origin is not None:
        return origin in settings.ALLOWED_ORIGINS
    return bearer_token(request.headers.getlist("authorization")) is not None
```

Keep the 403 response and security headers exactly as they are. Update the
comment above the middleware to explain why a Bearer request without `Origin`
cannot be a cross-site browser request (CORS refuses the `Authorization` header,
and such a request is never authenticated by cookies).

- [ ] **Step 7: Run the tests and confirm they pass**

Run: `.venv/Scripts/python -m pytest tests/test_bearer_auth.py tests/test_auth.py -q`
Expected: all pass.

- [ ] **Step 8: Run the whole backend suite**

Run: `.venv/Scripts/python -m pytest -q`
Expected: all pass (172 before this task, plus the new tests).

- [ ] **Step 9: No commit** (repository rule). Leave the changes in the working tree.

---

### Task 2: Native sign-in routes

**Files:**
- Modify: `backend/app/api/routes/auth.py`
- Modify: `backend/app/schemas/auth.py`
- Modify: `backend/app/main.py`
- Modify: `backend/tests/support.py`
- Create: `backend/tests/test_native_auth.py`

**Interfaces:**
- Consumes (Task 1): `ACCESS_TOKEN_TYPE`, `NATIVE_ACCESS_TOKEN_TYPE`,
  `create_access_token(..., token_type=...)`, `decode_access_token(..., token_type=...)`,
  `bearer_token(values)`, `support.bearer(token)`.
- Produces, in `app.api.routes.auth`:
  - `NATIVE_AUTH_PATHS: frozenset[str]` =
    `{"/api/v1/auth/native/register", "/api/v1/auth/native/login", "/api/v1/auth/native/refresh", "/api/v1/auth/native/logout"}`
  - routes `native_register`, `native_login`, `native_refresh`, `native_logout`
  - private helpers shared with the cookie routes:
    `_create_account(db, payload: RegisterRequest, *, token_type: str) -> tuple[User, str, str]`,
    `_verify_login(db, payload: LoginRequest) -> User`,
    `_start_session(db, user: User, *, token_type: str) -> tuple[str, str]`,
    `_rotate_refresh(db, presented: str | None, *, token_type: str) -> _Rotation`,
    `_revoke(db, *, access_token: str | None, access_token_type: str, refresh_token: str | None) -> None`,
    `_token_payload(access_token: str, refresh_token: str) -> dict[str, object]`
  - `@dataclass(frozen=True) class _Rotation: access_token: str | None = None; refresh_token: str | None = None; clear_cookies: bool = True`
- Produces, in `app.schemas.auth`: `NativeRefreshRequest(refresh_token: str)` and
  `NativeLogoutRequest(refresh_token: str | None = None)`, both with
  `min_length=1, max_length=128`.
- Produces, in `tests/support.py`: `NATIVE_AUTH = "/api/v1/auth/native"`,
  `native_register(client, *, username=None, auth_secret=None, public_key=None, headers=None)`
  returning `(response, username, auth_secret, public_key)`, and
  `native_login(client, username, auth_secret, *, headers=None)`.

- [ ] **Step 1: Write the failing tests** in `backend/tests/test_native_auth.py`

```python
import sqlite3
from datetime import datetime

import jwt
import pytest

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


def test_native_auth_paths_are_real_routes() -> None:
    posts = {
        route.path
        for route in app.routes
        if "POST" in getattr(route, "methods", set())
    }

    assert NATIVE_AUTH_PATHS <= posts
    assert len(NATIVE_AUTH_PATHS) == 4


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
```

- [ ] **Step 2: Run the new tests and confirm they fail**

Run: `.venv/Scripts/python -m pytest tests/test_native_auth.py -q`
Expected: collection error `ImportError: cannot import name 'NATIVE_AUTH_PATHS'`.

- [ ] **Step 3: Add the support helpers** listed in Interfaces to `tests/support.py`
(`native_register` posts to `f"{NATIVE_AUTH}/register"` with the same JSON as
`register`; `headers` defaults to `{}`, so no `Origin` is sent).

- [ ] **Step 4: Add the request schemas** to `app/schemas/auth.py` as in Interfaces
(`Field(min_length=1, max_length=128)`; the logout field defaults to `None`).

- [ ] **Step 5: Extract the shared helpers in `app/api/routes/auth.py`**

Move logic out of the cookie routes without changing their behaviour:
`_create_account` is the body of `register` between the rate limit and
`_set_auth_cookies`; `_verify_login` and `_start_session` split the body of
`login`; `_rotate_refresh` is the body of `refresh` with each
`return _reject_refresh(clear_cookies=X)` (including the two inside
`_reject_revoked_session`) becoming `return _Rotation(clear_cookies=X)`; `_revoke`
is the body of `logout` before `_clear_auth_cookies`. Each passes `token_type` to
`create_access_token` / `decode_access_token`. The cookie routes call the helpers
with `ACCESS_TOKEN_TYPE` and keep their cookie handling.

- [ ] **Step 6: Run the existing auth suites to prove the refactor changed nothing**

Run: `.venv/Scripts/python -m pytest tests/test_auth.py tests/test_session_state.py tests/test_access_liveness.py tests/test_hardening.py -q`
Expected: all pass.

- [ ] **Step 7: Add the native routes and `NATIVE_AUTH_PATHS`**

`native_register(payload: RegisterRequest, request: Request, db)` (status 201) and
`native_login(payload: LoginRequest, request: Request, db)` apply the same
limiters and keys as the web routes, then return
`{"user": _user_payload(user), **_token_payload(...)}`.
`native_refresh(payload: NativeRefreshRequest, db)` returns `_token_payload(...)`
or `_reject_refresh(clear_cookies=False)`.
`native_logout(request: Request, payload: NativeLogoutRequest | None = None, db)`
revokes via `_revoke` with `bearer_token(request.headers.getlist("authorization"))`
and `NATIVE_ACCESS_TOKEN_TYPE`, and returns `{"status": "ok"}`. None of them takes
a `Response` parameter or touches cookies. Build `NATIVE_AUTH_PATHS` from
`router.prefix` plus `/native/register`, `/native/login`, `/native/refresh`,
`/native/logout`.

- [ ] **Step 8: Exempt the native paths in `app/main.py`**

In `_origin_allowed`, when `origin is None`, return `True` for
`request.url.path in auth.NATIVE_AUTH_PATHS` before the Bearer check.

- [ ] **Step 9: Run the native tests and confirm they pass**

Run: `.venv/Scripts/python -m pytest tests/test_native_auth.py -q`
Expected: all pass.

- [ ] **Step 10: Run the whole backend suite**

Run: `.venv/Scripts/python -m pytest -q`
Expected: all pass.

- [ ] **Step 11: No commit** (repository rule).

---

### Task 3: Documentation

**Files:**
- Modify: `docs/PROTOCOL.md` (§5.3 cookies and tokens, §9 API summary)
- Modify: `docs/THREAT_MODEL.md` (§5 trust assumptions or §3.6, whichever names client auth)
- Modify: `docs/SECURITY_FINDINGS.md` (§8b, a "Later change" note)
- Modify: `README.md` (the Origin paragraph after the dev-server setup)
- Modify: `CHANGELOG.md` (`[Unreleased]`, under `### Added` and `### Changed`)

**Interfaces:**
- Consumes: the behaviour pinned by Tasks 1 and 2; every statement must match a test.

- [ ] **Step 1: PROTOCOL.md.** Replace "The API accepts only cookies, not an
`Authorization: Bearer` header" with the two-transport rule; rewrite the Origin
bullet to the new rule and drop "Non-browser clients must therefore send an
explicit `Origin` header"; add a "Native clients" subsection with the four
endpoints, request and response bodies, token types, memory-only storage, refresh
rules and logout; add the native rows to the §9 table and change "Access cookie"
to "Access cookie or Bearer token".

- [ ] **Step 2: THREAT_MODEL.md.** State why a Bearer request without `Origin` is not
a CSRF vector, that native tokens are bearer credentials the client must keep in
memory only, and that sessions are shared between transports so reuse detection
revokes both.

- [ ] **Step 3: SECURITY_FINDINGS.md.** Under §8b add a "Later change" paragraph:
the missing-`Origin` case now passes only for a well-formed Bearer header or the
four exact native paths, pinned by the Task 1 and Task 2 test names.

- [ ] **Step 4: README.md and CHANGELOG.md.** One sentence in README next to the
Origin paragraph; CHANGELOG entries for the native endpoints (Added) and the Origin
rule (Changed).

- [ ] **Step 5: Check every doc claim against the code.**

Run: `grep -n -i -E "bearer|native" docs/PROTOCOL.md docs/THREAT_MODEL.md docs/SECURITY_FINDINGS.md README.md CHANGELOG.md`
Expected: each hit describes behaviour a Task 1 or Task 2 test pins.

- [ ] **Step 6: Final verification**

Run: `.venv/Scripts/python -m pytest -q` (backend), then from `frontend/`:
`npm run typecheck`, `npm test`, `npm run build`.
Expected: all green; the frontend is untouched.

- [ ] **Step 7: No commit** (repository rule). Hand over the file list and the
commands for the user to commit.
