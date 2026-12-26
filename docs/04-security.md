# 04 - Security & STRIDE Threat Model

## Core Security Controls

1. **Envelope Encryption (`app/crypto.py`):** Each note is encrypted using a freshly generated 256-bit Fernet DEK; the DEK is encrypted with `MASTER_KEY` before storage. Compromising the database alone without `MASTER_KEY` does not expose active secrets, and revealed/revoked notes have both `encrypted_payload` and `wrapped_dek` overwritten with `""`.
2. **SHA-256 Token Hashing (`app/crypto.py`):** Share tokens carry 256 bits of entropy (`secrets.token_urlsafe(32)`) and only their SHA-256 hex digest (`token_hash`) is stored in `notes`.
3. **Atomic Single-View Redemption (`app/routes/notes.py`):** `POST /s/{raw_token}/reveal` executes a single conditional `UPDATE notes SET revealed_at = :now WHERE token_hash = :hash AND revealed_at IS NULL AND revoked_at IS NULL AND expires_at > :now RETURNING ...`. Database row/write locking ensures only one concurrent caller can claim a note.
4. **Bot-Safe Two-Step Reveal:** `GET /s/{raw_token}` never decrypts or modifies note state; redemption requires an explicit `POST` with a valid CSRF token.
5. **Authentication & CSRF (`app/auth.py`):** Passwords are hashed with Argon2id (`argon2-cffi`). Sessions use `itsdangerous.URLSafeTimedSerializer` in `HttpOnly`, `SameSite=Lax` cookies (`Secure=True` when `RENDER` is set). State-changing HTML forms validate a signed double-submit CSRF cookie using `hmac.compare_digest`.
6. **Rate Limiting (`app/ratelimit.py`):** Sliding-window in-memory limiter enforces 10 requests per 60 seconds per client IP on `POST /login`, `POST /register`, and `POST /s/{raw_token}/reveal`, returning HTTP `429`.
7. **HTTP Security Headers (`app/middleware.py`):** Every response sets `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Content-Security-Policy`, plus `Strict-Transport-Security` on Render and `Cache-Control: no-store` on authenticated and secret-reveal routes.

## STRIDE Analysis

| Category | Threat | Mitigation |
| --- | --- | --- |
| **Spoofing** | Credential stuffing or forged session cookies | Argon2 password hashing, signed timed session cookies (`SECRET_KEY`), rate limiting (`429`) on `/login` and `/register`. |
| **Tampering** | Cross-site request forgery on login, note creation, revocation, or reveal | Signed double-submit CSRF tokens verified with constant-time comparison on all state-changing forms; `SameSite=Lax` cookies. |
| **Repudiation** | Disputed note creation, revocation, or access | `audit_events` records `note_created`, `note_revoked`, and `note_revealed` with UTC timestamps, `note_id`, `user_id`, and client IP. |
| **Information Disclosure** | DB leak, browser/proxy caching, link preview bots, referrer leakage, token enumeration | Envelope encryption + payload erasure on reveal/revoke, `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, non-consuming `GET /s/{token}`, uniform HTTP `410` unavailable responses. |
| **Denial of Service** | Brute-force login/registration or token-guessing floods | Sliding-window rate limiting (`10 req / 60s / IP`) returning HTTP `429`. |
| **Elevation of Privilege** | Revoking another user's secret note or accessing `/dashboard` / `/api/classify` unauthenticated | `get_current_user` dependency (`401`) and explicit `note.owner_id != current_user.id` ownership check (`403`) on `/notes/{note_id}/revoke`. |
