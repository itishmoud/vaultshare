from collections.abc import Generator
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
import re
import threading

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from app.auth import CSRF_COOKIE_NAME
from app.crypto import decrypt_secret, encrypt_secret, generate_share_token, hash_token
from app.db import get_db
from app.main import app
from app.models import AuditEvent, Base, Note, utc_now


@pytest.fixture
def db_session_factory(
    tmp_path: Path,
) -> Generator[sessionmaker[Session], None, None]:
    db_path = tmp_path / "test_notes.db"
    test_engine = create_engine(
        f"sqlite:///{db_path}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )
    with test_engine.connect() as connection:
        connection.execute(text("PRAGMA journal_mode=WAL"))
        connection.execute(text("PRAGMA busy_timeout=30000"))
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


def create_note(
    client: TestClient,
    plaintext: str,
    expiry: str = "1h",
    sensitivity_label: str = "",
) -> str:
    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    csrf_token = extract_csrf_token(dashboard.text)
    response = client.post(
        "/notes",
        data={
            "plaintext": plaintext,
            "expiry": expiry,
            "sensitivity_label": sensitivity_label,
            "csrf_token": csrf_token,
        },
        follow_redirects=False,
    )
    assert response.status_code == 201
    return extract_share_token(response.text)


def test_envelope_encryption_round_trip() -> None:
    plaintext = "top-secret-db-password-98765"
    encrypted_payload, wrapped_dek = encrypt_secret(plaintext)
    second_payload, second_wrapped_dek = encrypt_secret(plaintext)

    assert plaintext not in encrypted_payload
    assert plaintext not in wrapped_dek
    assert encrypted_payload != second_payload
    assert wrapped_dek != second_wrapped_dek
    assert decrypt_secret(encrypted_payload, wrapped_dek) == plaintext

    raw_token, token_hash = generate_share_token()
    assert raw_token != token_hash
    assert hash_token(raw_token) == token_hash


def test_create_note_and_get_does_not_consume(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
) -> None:
    register_user(client, "creator@example.com", "strong-password-123")
    raw_token = create_note(client, "launch-code-42", expiry="1h", sensitivity_label="Internal")

    with db_session_factory() as db:
        note = db.scalar(select(Note).where(Note.token_hash == hash_token(raw_token)))
        assert note is not None
        assert note.token_hash != raw_token
        assert "launch-code-42" not in note.encrypted_payload
        assert "launch-code-42" not in note.wrapped_dek
        assert note.revealed_at is None
        assert note.sensitivity_label == "Internal"
        created_events = db.scalars(
            select(AuditEvent).where(
                AuditEvent.note_id == note.id,
                AuditEvent.event_type == "note_created",
            )
        ).all()
        assert len(created_events) == 1

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "Active" in dashboard.text
    assert "Internal" in dashboard.text

    with TestClient(app) as public_client:
        first_get = public_client.get(f"/s/{raw_token}")
        second_get = public_client.get(f"/s/{raw_token}")

    for response in (first_get, second_get):
        assert response.status_code == 200
        assert "launch-code-42" not in response.text
        assert "Reveal Secret" in response.text
        assert response.headers.get("cache-control") == "no-store"
        assert response.headers.get("referrer-policy") == "no-referrer"

    with db_session_factory() as db:
        note = db.scalar(select(Note).where(Note.token_hash == hash_token(raw_token)))
        assert note is not None
        assert note.revealed_at is None


def test_one_time_reveal_and_second_attempt_returns_410(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
) -> None:
    register_user(client, "alice@example.com", "strong-password-123")
    raw_token = create_note(client, "one-time-api-token-xyz", expiry="10m")

    with TestClient(app) as public_client:
        confirm_page = public_client.get(f"/s/{raw_token}")
        assert confirm_page.status_code == 200
        csrf_token = extract_csrf_token(confirm_page.text)

        first_reveal = public_client.post(
            f"/s/{raw_token}/reveal",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert first_reveal.status_code == 200
        assert "one-time-api-token-xyz" in first_reveal.text
        assert first_reveal.headers.get("cache-control") == "no-store"
        assert first_reveal.headers.get("referrer-policy") == "no-referrer"

        second_reveal = public_client.post(
            f"/s/{raw_token}/reveal",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert second_reveal.status_code == 410
        assert "one-time-api-token-xyz" not in second_reveal.text
        assert "unavailable or has already been viewed" in second_reveal.text

        subsequent_get = public_client.get(f"/s/{raw_token}")
        assert subsequent_get.status_code == 410

    with db_session_factory() as db:
        note = db.scalar(select(Note).where(Note.token_hash == hash_token(raw_token)))
        assert note is not None
        assert note.revealed_at is not None
        assert note.encrypted_payload == ""
        assert note.wrapped_dek == ""
        revealed_events = db.scalars(
            select(AuditEvent).where(
                AuditEvent.note_id == note.id,
                AuditEvent.event_type == "note_revealed",
            )
        ).all()
        assert len(revealed_events) == 1

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "Revealed" in dashboard.text


def test_expired_note_cannot_be_revealed(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
) -> None:
    register_user(client, "expiry@example.com", "strong-password-123")
    raw_token = create_note(client, "expired-secret-value", expiry="10m")

    with db_session_factory() as db:
        note = db.scalar(select(Note).where(Note.token_hash == hash_token(raw_token)))
        assert note is not None
        note.expires_at = utc_now() - timedelta(minutes=5)
        db.commit()

    with TestClient(app) as public_client:
        login_page = public_client.get("/login")
        csrf_token = extract_csrf_token(login_page.text)

        get_response = public_client.get(f"/s/{raw_token}")
        assert get_response.status_code == 410

        reveal_response = public_client.post(
            f"/s/{raw_token}/reveal",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert reveal_response.status_code == 410
        assert "expired-secret-value" not in reveal_response.text

    dashboard = client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "Expired" in dashboard.text


def test_revoked_note_cannot_be_revealed_and_other_user_cannot_revoke(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
) -> None:
    register_user(client, "owner@example.com", "strong-password-123")
    raw_token = create_note(client, "revokable-secret-value", expiry="24h")

    with db_session_factory() as db:
        note = db.scalar(select(Note).where(Note.token_hash == hash_token(raw_token)))
        assert note is not None
        note_id = note.id

    with TestClient(app) as other_client:
        other_csrf = register_user(other_client, "intruder@example.com", "other-password-123")
        forbidden_revoke = other_client.post(
            f"/notes/{note_id}/revoke",
            data={"csrf_token": other_csrf},
            follow_redirects=False,
        )
        assert forbidden_revoke.status_code == 403

    owner_dashboard = client.get("/dashboard")
    owner_csrf = extract_csrf_token(owner_dashboard.text)
    revoke_response = client.post(
        f"/notes/{note_id}/revoke",
        data={"csrf_token": owner_csrf},
        follow_redirects=False,
    )
    assert revoke_response.status_code == 303
    assert revoke_response.headers["location"] == "/dashboard"

    with db_session_factory() as db:
        note = db.get(Note, note_id)
        assert note is not None
        assert note.revoked_at is not None
        revoked_events = db.scalars(
            select(AuditEvent).where(
                AuditEvent.note_id == note_id,
                AuditEvent.event_type == "note_revoked",
            )
        ).all()
        assert len(revoked_events) == 1

    with TestClient(app) as public_client:
        login_page = public_client.get("/login")
        csrf_token = extract_csrf_token(login_page.text)

        get_response = public_client.get(f"/s/{raw_token}")
        assert get_response.status_code == 410

        reveal_response = public_client.post(
            f"/s/{raw_token}/reveal",
            data={"csrf_token": csrf_token},
            follow_redirects=False,
        )
        assert reveal_response.status_code == 410
        assert "revokable-secret-value" not in reveal_response.text

    updated_dashboard = client.get("/dashboard")
    assert updated_dashboard.status_code == 200
    assert "Revoked" in updated_dashboard.text


def test_concurrent_reveal_allows_exactly_one_success(
    client: TestClient,
    db_session_factory: sessionmaker[Session],
) -> None:
    register_user(client, "concurrent@example.com", "strong-password-123")
    secret_value = "race-condition-secret-999"
    raw_token = create_note(client, secret_value, expiry="7d")

    with TestClient(app) as setup_client:
        confirm_page = setup_client.get(f"/s/{raw_token}")
        assert confirm_page.status_code == 200
        csrf_token = extract_csrf_token(confirm_page.text)
        csrf_cookie = setup_client.cookies.get(CSRF_COOKIE_NAME)
        assert csrf_cookie is not None

    barrier = threading.Barrier(5)

    def attempt_reveal() -> tuple[int, str]:
        with TestClient(app, cookies={CSRF_COOKIE_NAME: csrf_cookie}) as worker_client:
            barrier.wait()
            response = worker_client.post(
                f"/s/{raw_token}/reveal",
                data={"csrf_token": csrf_token},
                follow_redirects=False,
            )
            return response.status_code, response.text

    with ThreadPoolExecutor(max_workers=5) as executor:
        results = list(executor.map(lambda _: attempt_reveal(), range(5)))

    statuses = [status_code for status_code, _ in results]
    assert statuses.count(200) == 1
    assert statuses.count(410) == 4

    for status_code, body in results:
        if status_code == 200:
            assert secret_value in body
        else:
            assert secret_value not in body

    with db_session_factory() as db:
        note = db.scalar(select(Note).where(Note.token_hash == hash_token(raw_token)))
        assert note is not None
        assert note.revealed_at is not None
        assert note.encrypted_payload == ""
        assert note.wrapped_dek == ""
        revealed_events = db.scalars(
            select(AuditEvent).where(
                AuditEvent.note_id == note.id,
                AuditEvent.event_type == "note_revealed",
            )
        ).all()
        assert len(revealed_events) == 1
