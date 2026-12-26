# Changelog

All notable changes to VaultShare are documented in this file.

## [1.0.0] - 2026-12-26

### Added
- **Core Service & CI (Phase 0):** FastAPI application, SQLAlchemy engine with `pool_pre_ping`, `GET /health` database connectivity check, pytest suite, and GitHub Actions CI on Python 3.12.
- **Schema, Migrations & Sessions (Phase 1):** SQLAlchemy 2.0 `users`, `notes`, and `audit_events` tables, Alembic initial migration (`4998b4781431`), Argon2id password hashing, signed `itsdangerous` session cookies, signed double-submit CSRF protection, and `/register`, `/login`, `/logout`, `/me` routes.
- **Envelope Encryption & Atomic Reveal (Phase 2):** Per-note Fernet DEK encryption wrapped with `MASTER_KEY`, SHA-256 share token hashing, owner `/dashboard`, `POST /notes`, `POST /notes/{id}/revoke`, two-step `GET /s/{token}` confirmation, and atomic `POST /s/{token}/reveal` with ciphertext erasure and concurrency tests.
- **AI Credential Sensitivity Advisor (Phase 3):** Reproducible 900-sample synthetic dataset (`ml/generate_data.py`), regex baseline vs. character n-gram TF-IDF + LogisticRegression training pipeline (`ml/train.py`, `ml/metrics.json`, `ml/sensitivity_model.joblib`), `POST /api/classify`, automatic `sensitivity_label` persistence on note creation, and live dashboard advisory UI.
- **Security Hardening, UI Polish & Docs (Phase 4):** Global security headers middleware (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` on Render, `Cache-Control: no-store` on sensitive routes), sliding-window IP rate limiter (`429`), root `/` redirect, responsive dark/slate UI with status and sensitivity badges, security/persistence test suite, and complete documentation.
