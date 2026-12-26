import re
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.db import get_db
from app.main import app
from app.models import Base


@pytest.fixture
def client(tmp_path: Path) -> Generator[TestClient, None, None]:
    db_path = tmp_path / "test.db"
    test_engine = create_engine(
        f"sqlite:///{db_path}",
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


def extract_csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_me_requires_authentication(client: TestClient) -> None:
    response = client.get("/me")
    assert response.status_code == 401


def test_register_me_and_logout_flow(client: TestClient) -> None:
    register_page = client.get("/register")
    assert register_page.status_code == 200
    csrf_token = extract_csrf_token(register_page.text)

    register_response = client.post(
        "/register",
        data={
            "email": "alice@example.com",
            "password": "super-secret-password",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert register_response.status_code == 303
    assert register_response.headers["location"] == "/dashboard"

    me_response = client.get("/me")
    assert me_response.status_code == 200
    payload = me_response.json()
    assert payload["email"] == "alice@example.com"
    assert isinstance(payload["id"], str)
    assert payload["id"]

    logout_response = client.post(
        "/logout",
        data={"csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert logout_response.status_code == 303
    assert logout_response.headers["location"] == "/login"

    me_after_logout = client.get("/me")
    assert me_after_logout.status_code == 401


def test_login_valid_and_invalid_credentials(client: TestClient) -> None:
    register_page = client.get("/register")
    csrf_token = extract_csrf_token(register_page.text)

    register_response = client.post(
        "/register",
        data={
            "email": "bob@example.com",
            "password": "correct-password-123",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert register_response.status_code == 303

    client.post("/logout", data={"csrf_token": csrf_token}, follow_redirects=False)

    login_page = client.get("/login")
    assert login_page.status_code == 200
    login_csrf = extract_csrf_token(login_page.text)

    bad_login = client.post(
        "/login",
        data={
            "email": "bob@example.com",
            "password": "wrong-password",
            "csrf_token": login_csrf,
        },
        follow_redirects=False,
    )
    assert bad_login.status_code == 401
    assert client.get("/me").status_code == 401

    good_login = client.post(
        "/login",
        data={
            "email": "bob@example.com",
            "password": "correct-password-123",
            "csrf_token": login_csrf,
        },
        follow_redirects=False,
    )
    assert good_login.status_code == 303
    assert good_login.headers["location"] == "/dashboard"

    me_response = client.get("/me")
    assert me_response.status_code == 200
    assert me_response.json()["email"] == "bob@example.com"


def test_duplicate_email_registration_rejected(client: TestClient) -> None:
    register_page = client.get("/register")
    csrf_token = extract_csrf_token(register_page.text)

    first = client.post(
        "/register",
        data={
            "email": "dup@example.com",
            "password": "password-one",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert first.status_code == 303

    duplicate = client.post(
        "/register",
        data={
            "email": "DUP@example.com",
            "password": "password-two",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert duplicate.status_code == 409


def test_missing_or_invalid_csrf_returns_403(client: TestClient) -> None:
    missing_register = client.post(
        "/register",
        data={"email": "no-csrf@example.com", "password": "password123"},
        follow_redirects=False,
    )
    assert missing_register.status_code == 403

    client.get("/register")
    invalid_register = client.post(
        "/register",
        data={
            "email": "bad-csrf@example.com",
            "password": "password123",
            "csrf_token": "not-a-valid-token",
        },
        follow_redirects=False,
    )
    assert invalid_register.status_code == 403

    missing_login = client.post(
        "/login",
        data={"email": "no-csrf@example.com", "password": "password123"},
        follow_redirects=False,
    )
    assert missing_login.status_code == 403

    client.get("/login")
    invalid_login = client.post(
        "/login",
        data={
            "email": "bad-csrf@example.com",
            "password": "password123",
            "csrf_token": "not-a-valid-token",
        },
        follow_redirects=False,
    )
    assert invalid_login.status_code == 403

    missing_logout = client.post("/logout", follow_redirects=False)
    assert missing_logout.status_code == 403
