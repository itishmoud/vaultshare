# 01 - Requirements

## Product Goal

VaultShare enables authenticated users to share sensitive text (credentials, API keys, private notes) over one-time, expiring links without leaving plaintext in chat logs, email threads, or database dumps.

## Functional Requirements

1. **Health Monitoring:** Expose `GET /health` returning HTTP `200` when the database responds to `SELECT 1` and HTTP `503` when degraded.
2. **Account Lifecycle:** Support email/password registration (`POST /register`), login (`POST /login`), logout (`POST /logout`), session inspection (`GET /me`), and root routing (`GET /`).
3. **One-Time Secret Creation:** Authenticated users create notes via `POST /notes` with an expiry of `10m`, `1h`, `24h`, or `7d` and receive a one-time `/s/{raw_token}` URL displayed exactly once.
4. **Owner Dashboard & Revocation:** Authenticated users view their notes' metadata (`id`, `created_at`, `expires_at`, computed status, `sensitivity_label`) on `GET /dashboard` and revoke active notes via `POST /notes/{note_id}/revoke`.
5. **Two-Step Atomic Reveal:**
   - `GET /s/{raw_token}` displays a confirmation page without consuming or decrypting the note.
   - `POST /s/{raw_token}/reveal` atomically marks the note revealed, decrypts once, destroys the stored ciphertext and wrapped DEK, and renders the plaintext once.
   - Missing, expired, revoked, or already-viewed tokens return a generic HTTP `410` unavailable page.
6. **AI Sensitivity Advisor:** `POST /api/classify` classifies secret snippets into `high_sensitivity`, `medium_sensitivity`, or `low_sensitivity` with confidence, suggested expiry, and plain-language advice; `POST /notes` records the predicted label automatically.

## Non-Functional Requirements

- **Confidentiality:** Plaintext is never persisted; per-note DEKs are wrapped with `MASTER_KEY`; raw share tokens are never stored.
- **Concurrency Safety:** Under simultaneous reveal requests, at most one caller receives the secret.
- **Web Security:** Enforce CSRF validation, Argon2 password hashing, `HttpOnly`/`SameSite=Lax` cookies (`Secure` in production), security headers, and sliding-window rate limiting.
- **Portability:** Support PostgreSQL (Neon/Render) in production and SQLite in local development and isolated pytest runs.
