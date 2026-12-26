# 05 - Testing & Traceability Matrix

Run the full automated test suite with:

```bash
pytest -q
```

All tests use isolated per-test SQLite databases under pytest's `tmp_path` fixture so `local_dev.db` is never modified, and `tests/conftest.py` resets the in-memory rate limiter between tests.

## Traceability Matrix

| Suite | Test Case | Requirement / Control Verified |
| --- | --- | --- |
| `tests/test_health.py` | `test_health` | `GET /health` returns HTTP `200` and `{"status": "ok", "database": "connected"}`. |
| `tests/test_auth.py` | `test_me_requires_authentication` | `GET /me` rejects unauthenticated requests with `401`. |
| `tests/test_auth.py` | `test_register_me_and_logout_flow` | Full registration, session cookie issuance, `/me` lookup, logout cookie clearing, and post-logout `401`. |
| `tests/test_auth.py` | `test_login_valid_and_invalid_credentials` | Wrong password returns `401`; valid credentials authenticate and unlock `/me`. |
| `tests/test_auth.py` | `test_duplicate_email_registration_rejected` | Case-insensitive duplicate email registration returns `409`. |
| `tests/test_auth.py` | `test_missing_or_invalid_csrf_returns_403` | Missing or tampered CSRF tokens on `/register`, `/login`, and `/logout` return `403`. |
| `tests/test_notes.py` | `test_envelope_encryption_round_trip` | Fresh per-note DEK encryption, plaintext absent from ciphertext/wrapped DEK, round-trip decrypt, SHA-256 token hashing. |
| `tests/test_notes.py` | `test_create_note_and_get_does_not_consume` | Note creation stores only `token_hash` and ciphertext, logs `note_created`, and repeated `GET /s/{token}` does not consume the secret. |
| `tests/test_notes.py` | `test_one_time_reveal_and_second_attempt_returns_410` | First `POST /s/{token}/reveal` returns plaintext with `no-store`/`no-referrer` and destroys stored payload; replay returns `410`. |
| `tests/test_notes.py` | `test_expired_note_cannot_be_revealed` | Expired notes return `410` on both `GET` and `POST` reveal and display `Expired` on `/dashboard`. |
| `tests/test_notes.py` | `test_revoked_note_cannot_be_revealed_and_other_user_cannot_revoke` | Cross-user revoke returns `403`; owner revoke logs `note_revoked` and causes reveal to return `410`. |
| `tests/test_notes.py` | `test_concurrent_reveal_allows_exactly_one_success` | Five simultaneous `POST /s/{token}/reveal` threads yield exactly one `200` and four `410`s, with one `note_revealed` audit event. |
| `tests/test_classifier.py` | `test_model_artifact_classifies_high_and_low_sensitivity` | Serialized `ml/sensitivity_model.joblib` classifies synthetic API keys / DB URLs as `high_sensitivity` (`10m`) and benign notes as `low_sensitivity` (`24h`). |
| `tests/test_classifier.py` | `test_api_classify_requires_auth_and_returns_prediction` | `POST /api/classify` returns `401` logged out and `200` with `label`, `confidence`, `suggested_expiry`, and `advisory_message` logged in. |
| `tests/test_classifier.py` | `test_create_note_populates_sensitivity_label` | `POST /notes` automatically classifies plaintext and persists `sensitivity_label`. |
| `tests/test_security.py` | `test_security_headers_present_on_health_and_login` | Verifies `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `CSP`, and conditional `HSTS` on Render. |
| `tests/test_security.py` | `test_root_redirect_and_authenticated_no_store_header` | Verifies `GET /` redirects guests to `/login`, logged-in users to `/dashboard`, and sets `Cache-Control: no-store`. |
| `tests/test_security.py` | `test_login_rate_limiting_returns_429` | Verifies the 11th `POST /login` within 60 seconds returns HTTP `429`. |
| `tests/test_security.py` | `test_note_persists_across_fresh_database_sessions` | Verifies a note created in one DB engine/session persists and reveals cleanly in a brand-new engine/session. |

## Continuous Integration

`.github/workflows/ci.yml` installs `requirements.txt` and runs `pytest -q` on Python 3.12 on every push and pull request targeting `main`.
