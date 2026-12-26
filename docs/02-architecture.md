# 02 - Architecture

## System Components

- **Web Layer (`app/main.py`, `app/routes/auth.py`, `app/routes/notes.py`):** FastAPI server rendering server-side Jinja2 templates and JSON endpoints (`/health`, `/me`, `/api/classify`).
- **Security Layer (`app/auth.py`, `app/middleware.py`, `app/ratelimit.py`):** Argon2 password hashing, `itsdangerous` signed session and double-submit CSRF tokens, response security headers middleware, and sliding-window rate limiting.
- **Cryptography Layer (`app/crypto.py`):** Envelope encryption with per-note Fernet DEKs wrapped by `MASTER_KEY` and SHA-256 share token hashing.
- **ML Advisor (`app/classifier.py`, `ml/`):** Lazy-loaded scikit-learn `Pipeline` (`TfidfVectorizer` + `LogisticRegression`) loaded from `ml/sensitivity_model.joblib`.
- **Persistence Layer (`app/db.py`, `app/models.py`, `alembic/`):** SQLAlchemy 2.0 ORM and Alembic migrations supporting PostgreSQL (`psycopg`) and SQLite.

## Envelope Encryption & Atomic Reveal Flow

```mermaid
sequenceDiagram
    participant Owner
    participant App as FastAPI App
    participant ML as Sensitivity Classifier
    participant Crypto as Envelope Crypto
    participant DB as PostgreSQL / SQLite
    participant Recipient

    Owner->>App: POST /notes (plaintext, expiry, csrf_token)
    App->>ML: classify_text(plaintext)
    ML-->>App: label (high / medium / low)
    App->>Crypto: encrypt_secret(plaintext)
    Crypto-->>App: (encrypted_payload, wrapped_dek)
    App->>Crypto: generate_share_token()
    Crypto-->>App: (raw_token, token_hash)
    App->>DB: INSERT notes (token_hash, encrypted_payload, wrapped_dek, expires_at, sensitivity_label)
    App->>DB: INSERT audit_events (note_created)
    App-->>Owner: 201 note_created.html (/s/raw_token shown once)

    Recipient->>App: GET /s/raw_token
    App->>DB: SELECT note by sha256(raw_token)
    App-->>Recipient: 200 reveal_confirm.html (not consumed)

    Recipient->>App: POST /s/raw_token/reveal (csrf_token)
    App->>DB: UPDATE notes SET revealed_at=now WHERE token_hash=? AND revealed_at IS NULL AND revoked_at IS NULL AND expires_at > now RETURNING id, encrypted_payload, wrapped_dek
    alt 0 rows returned
        App-->>Recipient: 410 note_unavailable.html
    else 1 row returned
        App->>Crypto: decrypt_secret(encrypted_payload, wrapped_dek)
        Crypto-->>App: plaintext
        App->>DB: UPDATE notes SET encrypted_payload='', wrapped_dek='' WHERE id=?
        App->>DB: INSERT audit_events (note_revealed)
        App-->>Recipient: 200 reveal_secret.html (Cache-Control: no-store)
    end
```

## Database Schema

- **`users`:** `id` (UUID PK), `email` (unique, indexed), `password_hash`, `created_at`.
- **`notes`:** `id` (UUID PK), `owner_id` (FK `users.id`), `token_hash` (unique, indexed), `encrypted_payload`, `wrapped_dek`, `expires_at`, `revealed_at`, `revoked_at`, `sensitivity_label`, `created_at`.
- **`audit_events`:** `id` (autoincrement PK), `user_id` (nullable FK `users.id`), `note_id` (nullable FK `notes.id`), `event_type`, `ip_address`, `created_at`.
