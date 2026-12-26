# 06 - Operations & Deployment

## Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `DATABASE_URL` | Production | SQLAlchemy PostgreSQL connection URI (`postgresql+psycopg://user:password@host/dbname?sslmode=require`). Defaults to `sqlite:///./local_dev.db` locally. |
| `MASTER_KEY` | Production | URL-safe base64 32-byte Fernet key used to wrap per-note DEKs. Falls back to a deterministic dev-only key if unset. |
| `SECRET_KEY` | Production | Random secret string (e.g., 32+ hex chars) used to sign session and CSRF cookies. Falls back to a dev-only key if unset. |
| `RENDER` | Set automatically by Render | When truthy, enables `Secure` cookies and `Strict-Transport-Security` response headers. |

## Local Development

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
alembic upgrade head
uvicorn app.main:app --reload
```

## Database Migrations (Alembic)

Apply all migrations to the configured `DATABASE_URL`:

```bash
alembic upgrade head
```

Create a new migration after changing `app/models.py`:

```bash
alembic revision --autogenerate -m "describe change"
```

## Render + Neon Production Deployment

1. **Database (Neon PostgreSQL):**
   - Provision a Neon PostgreSQL database and copy the connection string using the `postgresql+psycopg://...?sslmode=require` scheme.
2. **Web Service (Render):**
   - Connect the GitHub repository on branch `main`.
   - **Build Command:** `pip install -r requirements.txt`
   - **Pre-Deploy Command (or Start Command prefix):** `alembic upgrade head`
   - **Start Command:** `alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port $PORT`
   - **Health Check Path:** `/health`
   - Configure `DATABASE_URL`, `MASTER_KEY`, and `SECRET_KEY` as secret environment variables in the Render dashboard.
3. **Verification:**
   - Confirm `GET https://vaultshare-b2vf.onrender.com/health` returns `200 {"status": "ok", "database": "connected"}`.
   - Verify HTTPS responses include `Strict-Transport-Security`, `Content-Security-Policy`, and `Secure` cookies.
