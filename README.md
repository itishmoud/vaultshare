# VaultShare

VaultShare is a FastAPI and PostgreSQL web application for sharing one-time, self-destructing encrypted secrets with envelope encryption, atomic single-view redemption, owner revocation, and an advisory AI credential sensitivity classifier.

**Live Deployment:** https://vaultshare-b2vf.onrender.com

## Key Features

- **Envelope Encryption:** Every note is encrypted with a fresh per-note Fernet Data Encryption Key (DEK), which is wrapped using an environment-provided `MASTER_KEY`.
- **Hashed One-Time Share Links:** Raw share tokens (`secrets.token_urlsafe(32)`) are shown once at creation time; only their SHA-256 hex digest is persisted.
- **Two-Step Atomic Reveal:** `GET /s/{token}` renders a non-consuming confirmation page (protecting against chat and email link-preview bots). `POST /s/{token}/reveal` performs a single atomic conditional `UPDATE ... RETURNING`, decrypts once, erases ciphertext and wrapped DEK from the database, and sets `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.
- **Owner Dashboard & Audit Trail:** Authenticated users can create notes with `10m`, `1h`, `24h`, or `7d` expiry, monitor status (`Active`, `Revealed`, `Revoked`, `Expired`), revoke active notes, and record `audit_events`.
- **AI Credential Sensitivity Advisor:** A scikit-learn character n-gram TF-IDF + LogisticRegression classifier predicts `high_sensitivity`, `medium_sensitivity`, or `low_sensitivity` and recommends an expiry window without blocking user choice.
- **Security Hardening:** Argon2 password hashing, signed `HttpOnly` / `SameSite=Lax` session cookies, signed double-submit CSRF protection, sliding-window rate limiting (`429`), and strict security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, and `HSTS` on Render).

## Quick Start

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
alembic upgrade head
uvicorn app.main:app --reload
```

On Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
alembic upgrade head
uvicorn app.main:app --reload
```

If `DATABASE_URL` is unset, VaultShare defaults to `sqlite:///./local_dev.db` for local development.

## Running Tests

```bash
pytest -q
```

To regenerate the synthetic dataset and retrain the ML model:

```bash
python ml/generate_data.py
python ml/train.py
```

## Sensitivity Classifier Metrics

Evaluated on a deterministic stratified 80/20 split of 900 synthetic snippets (`720` train / `180` test, `random_state=42`, source: `ml/metrics.json`):

| Model | Accuracy | Macro F1 | High F1 | Medium F1 | Low F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Regex Baseline | 0.9333 | 0.9346 | 0.9474 | 0.9474 | 0.9091 |
| TF-IDF (`char_wb` 3-5) + LogisticRegression | 1.0000 | 1.0000 | 1.0000 | 1.0000 | 1.0000 |

## Architecture

```mermaid
flowchart LR
    Owner[Owner Browser] -->|POST /api/classify| API[FastAPI App]
    Owner -->|POST /notes| API
    API -->|Predict Sensitivity| ML[TF-IDF + LogReg Model]
    API -->|Encrypt w/ Fresh DEK + Wrap w/ MASTER_KEY| Crypto[Envelope Crypto]
    API -->|Store token_hash, ciphertext, wrapped_dek| DB[(PostgreSQL / SQLite)]
    Recipient[Recipient Browser] -->|GET /s/token| API
    Recipient -->|POST /s/token/reveal| API
    API -->|Atomic UPDATE ... RETURNING + Destroy Ciphertext| DB
```

## Known Limitations

- Rate limiting is in-memory per process; multi-worker production deployments should back rate limiting with Redis or an edge proxy.
- The sensitivity classifier is trained on synthetic data and acts strictly as an advisory signal rather than a DLP enforcement gate.
- `MASTER_KEY` rotation requires a re-wrapping migration for still-active notes.

## Documentation

- [Requirements](docs/01-requirements.md)
- [Architecture](docs/02-architecture.md)
- [Data and Model](docs/03-data-and-model.md)
- [Security & Threat Model](docs/04-security.md)
- [Testing & Traceability](docs/05-testing.md)
- [Operations & Deployment](docs/06-operations.md)
- [User Guide](docs/07-user-guide.md)
- [AI Usage](docs/ai-usage.md)
- [ADR 0001: Envelope Encryption and Atomic Reveal](docs/adr/0001-envelope-encryption-and-atomic-reveal.md)
- [Changelog](CHANGELOG.md)
