"""Behind a proxy, each visitor needs their own sign-in limit."""
import pytest

from app.core.config import settings
from support import auth_headers, random_b64, register

HEADER = "CF-Connecting-IP"
LIMIT = 3


@pytest.fixture
def behind_proxy(monkeypatch):
    monkeypatch.setattr(settings, "CLIENT_IP_HEADER", HEADER)


def _login(client, username: str, headers: dict[str, str]) -> int:
    return client.post(
        "/api/v1/auth/login",
        json={"username": username, "authSecret": random_b64(32)},
        headers={**auth_headers(), **headers},
    ).status_code


def _statuses(client, headers_for) -> list[int]:
    _, username, _, _ = register(client)
    return [_login(client, username, headers_for(i)) for i in range(LIMIT + 1)]


def test_one_visitor_cannot_use_up_everyone_elses_attempts(client, behind_proxy) -> None:
    _, username, _, _ = register(client)
    for _ in range(LIMIT):
        assert _login(client, username, {HEADER: "203.0.113.1"}) == 401
    assert _login(client, username, {HEADER: "203.0.113.1"}) == 429

    assert _login(client, username, {HEADER: "203.0.113.2"}) == 401


def test_an_ipv6_visitor_cannot_rotate_addresses_inside_their_network(client, behind_proxy) -> None:
    assert _statuses(client, lambda i: {HEADER: f"2001:db8:1:2::{i + 1}"})[-1] == 429


def test_separate_ipv6_networks_have_separate_limits(client, behind_proxy) -> None:
    assert _statuses(client, lambda i: {HEADER: f"2001:db8:1:{i + 1}::1"})[-1] == 401


@pytest.mark.parametrize("value", ["not-an-address", "", "203.0.113.1, 203.0.113.2"])
def test_a_malformed_address_falls_back_to_the_connection(client, behind_proxy, value) -> None:
    assert _statuses(client, lambda i: {HEADER: value and f"{value}{i}"})[-1] == 429


def test_the_header_is_ignored_unless_configured(client) -> None:
    assert settings.CLIENT_IP_HEADER is None
    assert _statuses(client, lambda i: {HEADER: f"203.0.113.{i + 1}"})[-1] == 429
