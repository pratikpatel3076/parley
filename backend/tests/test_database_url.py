import ssl

import pytest
from pydantic import ValidationError

from app.core.config import Settings
from app.db.database import postgres_options

NEON = "ep-quiet-sun-a1b2c3.ap-southeast-1.aws.neon.tech"


@pytest.mark.parametrize("scheme", ["postgresql", "postgres", "postgresql+asyncpg"])
def test_a_provider_connection_string_works_as_pasted(scheme: str) -> None:
    url, connect_args = postgres_options(
        f"{scheme}://parley:p%40ss@{NEON}/parley?sslmode=require&channel_binding=require"
    )

    assert url.drivername == "postgresql+asyncpg"
    assert (url.username, url.password, url.host, url.database) == (
        "parley",
        "p@ss",
        NEON,
        "parley",
    )
    # asyncpg rejects libpq's own parameters.
    assert dict(url.query) == {}
    assert connect_args["ssl"].verify_mode is ssl.CERT_REQUIRED


@pytest.mark.parametrize("query", ["", "?sslmode=prefer", "?sslmode=require", "?sslmode=verify-full"])
def test_postgres_always_checks_the_server_certificate(query: str) -> None:
    _, connect_args = postgres_options(f"postgresql://u:p@{NEON}/parley{query}")

    assert connect_args["ssl"].verify_mode is ssl.CERT_REQUIRED
    assert connect_args["ssl"].check_hostname is True


def test_tls_is_off_only_when_asked_for() -> None:
    _, connect_args = postgres_options("postgresql://u:p@127.0.0.1/parley?sslmode=disable")

    assert connect_args["ssl"] is False


def test_settings_reject_a_pooled_neon_address(monkeypatch) -> None:
    monkeypatch.setenv("SECRET_KEY", "test-" + "x" * 48)
    monkeypatch.setenv(
        "DATABASE_URL",
        "postgresql://u:hunter2@ep-quiet-sun-a1b2c3-pooler.ap-southeast-1.aws.neon.tech/parley",
    )

    with pytest.raises(ValidationError) as exc_info:
        Settings(_env_file=None)

    assert "Connection pooling" in str(exc_info.value)
    assert "hunter2" not in str(exc_info.value)
