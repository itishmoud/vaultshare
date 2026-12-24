import hmac
import os
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import Argon2Error
from fastapi import Depends, HTTPException, Request, Response, status
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from sqlalchemy.orm import Session

from app.db import get_db
from app.models import User

SESSION_COOKIE_NAME = "vaultshare_session"
CSRF_COOKIE_NAME = "vaultshare_csrf"
SESSION_MAX_AGE = 60 * 60 * 24 * 7
CSRF_MAX_AGE = 60 * 60 * 24
DEV_FALLBACK_SECRET_KEY = "dev-only-insecure-vaultshare-secret"

password_hasher = PasswordHasher()


def get_secret_key() -> str:
    return os.getenv("SECRET_KEY") or DEV_FALLBACK_SECRET_KEY


def get_session_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(get_secret_key(), salt="vaultshare-session")


def get_csrf_serializer() -> URLSafeTimedSerializer:
    return URLSafeTimedSerializer(get_secret_key(), salt="vaultshare-csrf")


def is_secure_cookie() -> bool:
    return bool(os.getenv("RENDER"))


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except Argon2Error:
        return False


def create_session_token(user_id: str) -> str:
    return get_session_serializer().dumps({"user_id": user_id})


def read_session_token(token: str) -> str | None:
    try:
        data = get_session_serializer().loads(token, max_age=SESSION_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return None
    user_id = data.get("user_id") if isinstance(data, dict) else None
    return user_id if isinstance(user_id, str) else None


def set_session_cookie(response: Response, user_id: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=create_session_token(user_id),
        max_age=SESSION_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=is_secure_cookie(),
        path="/",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(
        key=SESSION_COOKIE_NAME,
        httponly=True,
        samesite="lax",
        secure=is_secure_cookie(),
        path="/",
    )


def generate_csrf_token() -> str:
    return get_csrf_serializer().dumps(secrets.token_urlsafe(32))


def is_valid_csrf_signature(token: str) -> bool:
    try:
        get_csrf_serializer().loads(token, max_age=CSRF_MAX_AGE)
        return True
    except (BadSignature, SignatureExpired):
        return False


def get_or_create_csrf_token(request: Request) -> str:
    existing = request.cookies.get(CSRF_COOKIE_NAME)
    if existing and is_valid_csrf_signature(existing):
        return existing
    return generate_csrf_token()


def set_csrf_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=token,
        max_age=CSRF_MAX_AGE,
        httponly=True,
        samesite="lax",
        secure=is_secure_cookie(),
        path="/",
    )


def validate_csrf_token(request: Request, submitted_token: str | None) -> None:
    cookie_token = request.cookies.get(CSRF_COOKIE_NAME)
    if not cookie_token or not submitted_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )
    if not is_valid_csrf_signature(cookie_token) or not hmac.compare_digest(
        cookie_token,
        submitted_token,
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid CSRF token",
        )


def get_current_user(
    request: Request,
    db: Session = Depends(get_db),
) -> User:
    session_token = request.cookies.get(SESSION_COOKIE_NAME)
    if not session_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    user_id = read_session_token(session_token)
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    return user
