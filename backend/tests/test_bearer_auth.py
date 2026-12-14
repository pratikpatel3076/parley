from uuid import uuid4

import pytest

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
    native_token_for,
    register,
    use_auth,
)

INBOX = "/api/v1/messages/inbox"


def _native_token(client) -> tuple[str, str]:
    """Register over the cookie flow, then mint a native token for that session."""
    registered, username, *_ = register(client)
    assert registered.status_code == 201
    access, _ = auth_cookies(client)
    client.cookies.clear()
    return native_token_for(access), username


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
        (["Bearer\tabc"], None),
        (["Bearer abc "], None),
        (["Bearer abc def"], None),
        (["Bearer abc=x"], None),
        (["Bearer =="], None),
        (["Basic abc"], None),
        (["abc"], None),
        ([" Bearer abc"], None),
        (["Bearer abc", "Bearer abc"], None),
    ],
)
def test_bearer_token_accepts_exactly_one_strict_header(values, expected) -> None:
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


def test_a_bearer_request_without_origin_never_falls_back_to_cookies(
    client,
) -> None:
    _, bob = _native_token(client)
    register(client)  # the client now holds valid cookies for another user

    response = client.post(
        "/api/v1/messages",
        json=message_payload(bob),
        headers={"Authorization": "Bearer not-a-token"},
    )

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


@pytest.mark.parametrize("name", ["register", "login", "refresh", "logout"])
def test_a_bearer_header_does_not_exempt_the_cookie_auth_routes(
    client, name
) -> None:
    register(client)  # the client now holds access and refresh cookies

    response = client.post(
        f"/api/v1/auth/{name}", json={}, headers={"Authorization": "Bearer x"}
    )

    assert response.status_code == 403
    assert response.json() == {"detail": "Origin not allowed"}
    assert response.headers.get_list("set-cookie") == []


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
