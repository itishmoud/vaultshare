from pathlib import Path

from email_validator import EmailNotValidError, validate_email
from fastapi import APIRouter, Depends, Form, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.auth import (
    clear_session_cookie,
    get_current_user,
    get_or_create_csrf_token,
    hash_password,
    set_csrf_cookie,
    set_session_cookie,
    validate_csrf_token,
    verify_password,
)
from app.db import get_db
from app.models import User
from app.ratelimit import enforce_rate_limit

router = APIRouter()
templates = Jinja2Templates(
    directory=str(Path(__file__).resolve().parent.parent.parent / "templates")
)


def render_auth_template(
    request: Request,
    template_name: str,
    status_code: int = status.HTTP_200_OK,
    error: str | None = None,
    email: str = "",
) -> HTMLResponse:
    csrf_token = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request=request,
        name=template_name,
        context={"csrf_token": csrf_token, "error": error, "email": email},
        status_code=status_code,
    )
    set_csrf_cookie(response, csrf_token)
    return response


@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request) -> HTMLResponse:
    return render_auth_template(request, "register.html")


@router.post("/register")
def register_user(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str | None = Form(None),
    db: Session = Depends(get_db),
) -> Response:
    enforce_rate_limit(request, "register")
    validate_csrf_token(request, csrf_token)

    try:
        validated = validate_email(email, check_deliverability=False)
        normalized_email = validated.normalized.lower()
    except EmailNotValidError:
        return render_auth_template(
            request,
            "register.html",
            status_code=status.HTTP_400_BAD_REQUEST,
            error="Please enter a valid email address.",
        )

    if not password:
        return render_auth_template(
            request,
            "register.html",
            status_code=status.HTTP_400_BAD_REQUEST,
            error="Password is required.",
        )

    existing_user = db.scalar(select(User).where(User.email == normalized_email))
    if existing_user is not None:
        return render_auth_template(
            request,
            "register.html",
            status_code=status.HTTP_409_CONFLICT,
            error="An account with this email already exists.",
        )

    user = User(
        email=normalized_email,
        password_hash=hash_password(password),
    )
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        return render_auth_template(
            request,
            "register.html",
            status_code=status.HTTP_409_CONFLICT,
            error="An account with this email already exists.",
        )
    db.refresh(user)

    response = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(response, user.id)
    return response


@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request) -> HTMLResponse:
    return render_auth_template(request, "login.html")


@router.post("/login")
def login_user(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    csrf_token: str | None = Form(None),
    db: Session = Depends(get_db),
) -> Response:
    enforce_rate_limit(request, "login")
    validate_csrf_token(request, csrf_token)

    normalized_email = email.strip().lower()
    user = db.scalar(select(User).where(User.email == normalized_email))
    if user is None or not verify_password(user.password_hash, password):
        return render_auth_template(
            request,
            "login.html",
            status_code=status.HTTP_401_UNAUTHORIZED,
            error="Invalid email or password.",
            email=email.strip(),
        )

    response = RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    set_session_cookie(response, user.id)
    return response


@router.post("/logout")
def logout_user(
    request: Request,
    csrf_token: str | None = Form(None),
) -> Response:
    validate_csrf_token(request, csrf_token)
    response = RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(response)
    return response


@router.get("/me")
def current_user_profile(current_user: User = Depends(get_current_user)) -> dict[str, str]:
    return {"id": current_user.id, "email": current_user.email}
