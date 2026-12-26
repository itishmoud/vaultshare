from collections.abc import Generator
from pathlib import Path
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.db import get_db
from app.main import app
from app.models import Base
from app.ratelimit import reset_rate_limiter


@pytest.fixture
def isolated_db_path(tmp_path: Path) -> Path:
    return tmp_path / "security_test.db"


@pytest.fixture
def client(isolated_db_path: Path) -> Generator[TestClient, None, None]:
    reset_rate_limiter()
    test_engine = create_engine(
        f"sqlite:///{isolated_db_path}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=test_engine)
    testing_session_local = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
    )

    def override_get_db() -> Generator[Session, None, None]:
        db = testing_session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    try:
        with TestClient(app) as test_client:
            yield test_client
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
        reset_rate_limiter()


def extract_csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def extract_share_token(html: str) -> str:
    match = re.search(r"/s/([A-Za-z0-9_-]+)", html)
    assert match is not None
    return match.group(1)


def test_security_headers_present_on_health_and_login(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RENDER", raising=False)
    for path in ("/health", "/login"):
        response = client.get(path)
        assert response.status_code == 200
        assert response.headers.get("x-content-type-options") == "nosniff"
        assert response.headers.get("x-frame-options") == "DENY"
        assert response.headers.get("referrer-policy") == "no-referrer"
        assert response.headers.get("permissions-policy") == "geolocation=(), camera=(), microphone=()"
        csp = response.headers.get("content-security-policy", "")
        assert "default-src 'self'" in csp
        assert "frame-ancestors 'none'" in csp
        assert "strict-transport-security" not in response.headers

    monkeypatch.setenv("RENDER", "true")
    prod_response = client.get("/health")
    assert (
        prod_response.headers.get("strict-transport-security")
        == "max-age=31536000; includeSubDomains"
    )

    for auth_path in ("/login", "/register"):
        auth_response = client.get(auth_path)
        assert auth_response.status_code == 200
        assert auth_response.headers.get("cache-control") == "no-store"

    favicon_response = client.get("/favicon.ico")
    assert favicon_response.status_code == 200
    assert "image/svg+xml" in favicon_response.headers.get("content-type", "")


def test_unauthenticated_dashboard_redirects_browsers_and_rejects_api(
    client: TestClient,
) -> None:
    browser_response = client.get(
        "/dashboard",
        headers={"Accept": "text/html,application/xhtml+xml"},
        follow_redirects=False,
    )
    assert browser_response.status_code == 303
    assert browser_response.headers["location"] == "/login"

    api_response = client.get(
        "/dashboard",
        headers={"Accept": "application/json"},
        follow_redirects=False,
    )
    assert api_response.status_code == 401


def test_failed_login_preserves_submitted_email(client: TestClient) -> None:
    login_page = client.get("/login")
    csrf_token = extract_csrf_token(login_page.text)

    failed = client.post(
        "/login",
        data={
            "email": "remember.me@example.com",
            "password": "wrong-password",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert failed.status_code == 401
    assert 'value="remember.me@example.com"' in failed.text


def test_root_redirect_and_authenticated_no_store_header(client: TestClient) -> None:
    guest_root = client.get("/", follow_redirects=False)
    assert guest_root.status_code == 303
    assert guest_root.headers["location"] == "/login"

    register_page = client.get("/register")
    csrf_token = extract_csrf_token(register_page.text)
    register_response = client.post(
        "/register",
        data={
            "email": "redirect@example.com",
            "password": "strong-password-123",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert register_response.status_code == 303

    authed_root = client.get("/", follow_redirects=False)
    assert authed_root.status_code == 303
    assert authed_root.headers["location"] == "/dashboard"

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert dashboard.headers.get("cache-control") == "no-store"


def test_login_rate_limiting_returns_429(client: TestClient) -> None:
    login_page = client.get("/login")
    csrf_token = extract_csrf_token(login_page.text)

    for _ in range(10):
        response = client.post(
            "/login",
            data={
                "email": "nobody@example.com",
                "password": "wrong-password",
                "csrf_token": csrf_token,
            },
            follow_redirects=False,
        )
        assert response.status_code == 401

    blocked = client.post(
        "/login",
        data={
            "email": "nobody@example.com",
            "password": "wrong-password",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert blocked.status_code == 429


def test_note_persists_across_fresh_database_sessions(tmp_path: Path) -> None:
    db_path = tmp_path / "persistence.db"
    db_url = f"sqlite:///{db_path}"
    secret_text = "persisted-secret-across-sessions-777"

    engine_one = create_engine(db_url, connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine_one)
    session_factory_one = sessionmaker(autocommit=False, autoflush=False, bind=engine_one)

    def override_db_one() -> Generator[Session, None, None]:
        db = session_factory_one()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db_one
    try:
        with TestClient(app) as writer_client:
            reg_page = writer_client.get("/register")
            reg_csrf = extract_csrf_token(reg_page.text)
            writer_client.post(
                "/register",
                data={
                    "email": "persist@example.com",
                    "password": "strong-password-123",
                    "csrf_token": reg_csrf,
                },
                follow_redirects=False,
            )
            dash = writer_client.get("/dashboard")
            dash_csrf = extract_csrf_token(dash.text)
            created = writer_client.post(
                "/notes",
                data={
                    "plaintext": secret_text,
                    "expiry": "1h",
                    "csrf_token": dash_csrf,
                },
                follow_redirects=False,
            )
            assert created.status_code == 201
            raw_token = extract_share_token(created.text)
    finally:
        app.dependency_overrides.clear()
        engine_one.dispose()

    engine_two = create_engine(db_url, connect_args={"check_same_thread": False})
    session_factory_two = sessionmaker(autocommit=False, autoflush=False, bind=engine_two)

    def override_db_two() -> Generator[Session, None, None]:
        db = session_factory_two()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db_two
    try:
        with TestClient(app) as reader_client:
            confirm = reader_client.get(f"/s/{raw_token}")
            assert confirm.status_code == 200
            reveal_csrf = extract_csrf_token(confirm.text)
            revealed = reader_client.post(
                f"/s/{raw_token}/reveal",
                data={"csrf_token": reveal_csrf},
                follow_redirects=False,
            )
            assert revealed.status_code == 200
            assert secret_text in revealed.text
    finally:
        app.dependency_overrides.clear()
        engine_two.dispose()
