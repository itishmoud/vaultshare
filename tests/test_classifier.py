from collections.abc import Generator
from pathlib import Path
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session, sessionmaker

from app.classifier import classify_text
from app.crypto import hash_token
from app.db import get_db
from app.main import app
from app.models import Base, Note


@pytest.fixture
def db_session_factory(
    tmp_path: Path,
) -> Generator[sessionmaker[Session], None, None]:
    db_path = tmp_path / "test_classifier.db"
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
        yield testing_session_local
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()


@pytest.fixture
def client(
    db_session_factory: sessionmaker[Session],
) -> Generator[TestClient, None, None]:
    with TestClient(app) as test_client:
        yield test_client


def extract_csrf_token(html: str) -> str:
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def extract_share_token(html: str) -> str:
    match = re.search(r"/s/([A-Za-z0-9_-]+)", html)
    assert match is not None
    return match.group(1)


def register_user(client: TestClient, email: str, password: str) -> str:
    page = client.get("/register")
    assert page.status_code == 200
    csrf_token = extract_csrf_token(page.text)
    response = client.post(
        "/register",
        data={"email": email, "password": password, "csrf_token": csrf_token},
        follow_redirects=False,
    )
    assert response.status_code == 303
    return csrf_token


def test_model_artifact_classifies_high_and_low_sensitivity() -> None:
    api_key_result = classify_text("SERVICE_API_KEY=vsk_live_SyntheticKey9876543210abcdef123456")
    assert api_key_result["label"] == "high_sensitivity"
    assert api_key_result["suggested_expiry"] == "10m"
    assert 0.0 <= float(api_key_result["confidence"]) <= 1.0
    assert isinstance(api_key_result["advisory_message"], str)
    assert api_key_result["advisory_message"]

    db_url_result = classify_text(
        "DATABASE_URL=postgresql+psycopg://appuser:SyntheticPass9988@db.prod.example.net:5432/vaultshare?sslmode=require"
    )
    assert db_url_result["label"] == "high_sensitivity"
    assert db_url_result["suggested_expiry"] == "10m"

    plain_note_result = classify_text(
        "Shopping list: buy milk, eggs, sourdough bread, and coffee beans on the way home."
    )
    assert plain_note_result["label"] == "low_sensitivity"
    assert plain_note_result["suggested_expiry"] == "24h"
    assert 0.0 <= float(plain_note_result["confidence"]) <= 1.0


def test_api_classify_requires_auth_and_returns_prediction(client: TestClient) -> None:
    unauthenticated = client.post(
        "/api/classify",
        json={"text": "DATABASE_URL=postgresql://admin:FakePass12345@db.example.net:5432/app"},
    )
    assert unauthenticated.status_code == 401

    register_user(client, "advisor@example.com", "strong-password-123")

    authenticated = client.post(
        "/api/classify",
        json={"text": "DATABASE_URL=postgresql://admin:FakePass12345@db.example.net:5432/app"},
    )
    assert authenticated.status_code == 200
    body = authenticated.json()
    assert body["label"] == "high_sensitivity"
    assert body["suggested_expiry"] == "10m"
    assert 0.0 <= body["confidence"] <= 1.0
    assert isinstance(body["advisory_message"], str) and body["advisory_message"]


def test_create_note_populates_sensitivity_label(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
) -> None:
    register_user(client, "labelcheck@example.com", "strong-password-123")
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    csrf_token = extract_csrf_token(dashboard.text)

    high_response = client.post(
        "/notes",
        data={
            "plaintext": "AWS_ACCESS_KEY_ID=AKIXSYNTHETICEXAMPLE1\nAWS_SECRET_ACCESS_KEY=SyntheticSecretKeyValue1234567890abcdef12",
            "expiry": "1h",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert high_response.status_code == 201
    high_token = extract_share_token(high_response.text)

    low_response = client.post(
        "/notes",
        data={
            "plaintext": "Reminder: sprint planning on Tuesday at 10:30 AM in Room B.",
            "expiry": "24h",
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert low_response.status_code == 201
    low_token = extract_share_token(low_response.text)

    with db_session_factory() as db:
        high_note = db.scalar(select(Note).where(Note.token_hash == hash_token(high_token)))
        low_note = db.scalar(select(Note).where(Note.token_hash == hash_token(low_token)))
        assert high_note is not None
        assert low_note is not None
        assert high_note.sensitivity_label == "high_sensitivity"
        assert low_note.sensitivity_label == "low_sensitivity"
