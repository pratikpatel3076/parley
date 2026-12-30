"""The server hands out the built web app, so both share one origin."""
import pytest
from fastapi.testclient import TestClient

from app.core.config import settings
from app.main import create_app
from support import TEST_ORIGIN, auth_cookies, auth_headers, register


@pytest.fixture
def site(tmp_path, monkeypatch):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html><title>Parley</title>")
    (tmp_path / "manifest.webmanifest").write_text("{}")
    (tmp_path / "assets" / "index-abc123.js").write_text("export {}")
    (tmp_path.parent / "outside.txt").write_text("private")
    monkeypatch.setattr(settings, "FRONTEND_DIST", tmp_path)
    with TestClient(create_app(), base_url=TEST_ORIGIN) as client:
        yield client


def test_the_root_serves_the_web_app_and_is_rechecked_every_time(site) -> None:
    page = site.get("/")

    assert page.status_code == 200
    assert "<title>Parley</title>" in page.text
    # A cached page would keep pointing at files the next release removed.
    assert page.headers["cache-control"] == "no-cache"
    assert site.get("/manifest.webmanifest").headers["cache-control"] == "no-cache"


def test_hashed_files_are_cached_for_good(site) -> None:
    script = site.get("/assets/index-abc123.js")

    assert script.status_code == 200
    assert "javascript" in script.headers["content-type"]
    assert script.headers["cache-control"] == "public, max-age=31536000, immutable"


def test_a_missing_hashed_file_is_not_cached(site) -> None:
    missing = site.get("/assets/index-gone.js")

    assert missing.status_code == 404
    assert "immutable" not in missing.headers.get("cache-control", "")


def test_the_api_still_answers_beside_the_web_app(site) -> None:
    registered, *_ = register(site)
    assert registered.status_code == 201
    assert all(auth_cookies(site))
    assert site.get("/api/v1/messages/inbox").status_code == 200
    assert site.get("/health").json()["status"] == "ok"
    assert site.post("/api/v1/auth/logout", headers=auth_headers()).status_code == 200


def test_an_unknown_api_path_is_a_json_404_not_the_web_app(site) -> None:
    missing = site.get("/api/v1/nope")

    assert missing.status_code == 404
    assert missing.json() == {"detail": "Not Found"}


def test_the_wrong_method_on_an_api_path_is_still_a_405(site) -> None:
    assert site.get("/api/v1/auth/login").status_code == 405


@pytest.mark.parametrize("path", ["/../outside.txt", "/%2e%2e/outside.txt", "/assets/..%2f..%2foutside.txt"])
def test_files_outside_the_web_app_are_not_served(site, path: str) -> None:
    answer = site.get(path)

    assert answer.status_code == 404
    assert "private" not in answer.text


def test_without_a_build_the_server_is_api_only(client) -> None:
    assert client.get("/").status_code == 404
    assert client.get("/health").status_code == 200


def test_a_missing_build_folder_stops_the_server(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "FRONTEND_DIST", tmp_path / "nope")

    with pytest.raises(RuntimeError):
        create_app()


def _policy(response) -> dict[str, list[str]]:
    parts = response.headers["content-security-policy"].split(";")
    return {name: values for name, *values in (part.split() for part in parts)}


def test_pages_only_run_their_own_code(site) -> None:
    policy = _policy(site.get("/"))

    assert policy["default-src"] == ["'none'"]
    # libsodium is WebAssembly. That allowance does not permit eval().
    assert policy["script-src"] == ["'self'", "'wasm-unsafe-eval'"]
    assert policy["style-src"] == ["'self'"]
    assert policy["connect-src"] == ["'self'"]
    assert policy["frame-ancestors"] == ["'none'"]
    assert policy["base-uri"] == ["'none'"]


@pytest.mark.parametrize("path", ["/", "/health", "/assets/index-abc123.js", "/api/v1/messages/inbox", "/api/v1/nope"])
def test_every_response_carries_the_browser_protections(site, path: str) -> None:
    headers = site.get(path).headers

    assert "content-security-policy" in headers
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["strict-transport-security"] == "max-age=31536000"
    for feature in ("camera", "geolocation", "microphone"):
        assert f"{feature}=()" in headers["permissions-policy"]


def test_a_rejected_origin_carries_them_too(site) -> None:
    rejected = site.post("/api/v1/auth/logout", headers=auth_headers("https://evil.example"))

    assert rejected.status_code == 403
    assert "content-security-policy" in rejected.headers


@pytest.mark.parametrize("path", ["/docs", "/redoc", "/openapi.json"])
def test_api_docs_are_not_served_outside_debug(site, path: str) -> None:
    # Swagger UI runs a script from a public CDN on the origin that holds the
    # wrapped private keys.
    assert site.get(path).status_code == 404


@pytest.mark.parametrize("path", ["/", "/health", "/api/health"])
def test_uptime_monitors_can_ask_with_head(site, path: str) -> None:
    assert site.head(path).status_code == 200
