from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.auth import (
    get_current_user,
    get_optional_current_user,
    get_or_create_csrf_token,
    set_csrf_cookie,
    validate_csrf_token,
)
from app.classifier import classify_text
from app.crypto import decrypt_secret, encrypt_secret, generate_share_token, hash_token
from app.db import get_db
from app.models import AuditEvent, Note, User, utc_now
from app.ratelimit import enforce_rate_limit

router = APIRouter()
templates = Jinja2Templates(
    directory=str(Path(__file__).resolve().parent.parent.parent / "templates")
)

EXPIRY_OPTIONS: dict[str, timedelta] = {
    "10m": timedelta(minutes=10),
    "1h": timedelta(hours=1),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
}


class ClassifyRequest(BaseModel):
    text: str


def ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def get_client_ip(request: Request) -> str | None:
    forwarded_for = request.headers.get("x-forwarded-for")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()[:45]
    if request.client:
        return request.client.host[:45]
    return None


def get_note_status(note: Note, now: datetime) -> str:
    if note.revealed_at is not None:
        return "Revealed"
    if note.revoked_at is not None:
        return "Revoked"
    if ensure_utc(note.expires_at) <= now:
        return "Expired"
    return "Active"


def apply_sensitive_headers(response: Response) -> None:
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"


def build_dashboard_notes(db: Session, user_id: str) -> list[dict[str, object]]:
    now = utc_now()
    notes = db.scalars(
        select(Note)
        .where(Note.owner_id == user_id)
        .order_by(Note.created_at.desc())
    ).all()
    return [
        {
            "id": note.id,
            "created_at": ensure_utc(note.created_at),
            "expires_at": ensure_utc(note.expires_at),
            "status": get_note_status(note, now),
            "sensitivity_label": note.sensitivity_label,
        }
        for note in notes
    ]


def render_dashboard(
    request: Request,
    db: Session,
    current_user: User,
    status_code: int = status.HTTP_200_OK,
    error: str | None = None,
) -> HTMLResponse:
    csrf_token = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "user": current_user,
            "notes": build_dashboard_notes(db, current_user.id),
            "csrf_token": csrf_token,
            "error": error,
        },
        status_code=status_code,
    )
    set_csrf_cookie(response, csrf_token)
    return response


def render_unavailable(request: Request) -> HTMLResponse:
    response = templates.TemplateResponse(
        request=request,
        name="note_unavailable.html",
        context={},
        status_code=status.HTTP_410_GONE,
    )
    apply_sensitive_headers(response)
    return response


@router.post("/api/classify")
def classify_secret_text(
    payload: ClassifyRequest,
    current_user: User = Depends(get_current_user),
) -> dict[str, object]:
    return classify_text(payload.text)


@router.get("/dashboard", response_class=HTMLResponse)
def dashboard_page(
    request: Request,
    current_user: User | None = Depends(get_optional_current_user),
    db: Session = Depends(get_db),
) -> Response:
    if current_user is None:
        if "text/html" in request.headers.get("accept", "").lower():
            return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
        )
    return render_dashboard(request, db, current_user)


@router.post("/notes", response_class=HTMLResponse)
def create_note(
    request: Request,
    plaintext: str = Form(...),
    expiry: str = Form(...),
    csrf_token: str | None = Form(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    validate_csrf_token(request, csrf_token)

    if not plaintext.strip():
        return render_dashboard(
            request,
            db,
            current_user,
            status_code=status.HTTP_400_BAD_REQUEST,
            error="Secret text cannot be empty.",
        )

    expiry_delta = EXPIRY_OPTIONS.get(expiry)
    if expiry_delta is None:
        return render_dashboard(
            request,
            db,
            current_user,
            status_code=status.HTTP_400_BAD_REQUEST,
            error="Invalid expiry selection.",
        )

    classification = classify_text(plaintext)
    predicted_label = str(classification["label"])
    encrypted_payload, wrapped_dek = encrypt_secret(plaintext)
    raw_token, token_hash = generate_share_token()
    now = utc_now()

    note = Note(
        owner_id=current_user.id,
        token_hash=token_hash,
        encrypted_payload=encrypted_payload,
        wrapped_dek=wrapped_dek,
        expires_at=now + expiry_delta,
        sensitivity_label=predicted_label,
    )
    db.add(note)
    db.flush()

    db.add(
        AuditEvent(
            user_id=current_user.id,
            note_id=note.id,
            event_type="note_created",
            ip_address=get_client_ip(request),
        )
    )
    db.commit()

    share_path = f"/s/{raw_token}"
    share_url = f"{str(request.base_url).rstrip('/')}{share_path}"
    response = templates.TemplateResponse(
        request=request,
        name="note_created.html",
        context={
            "share_path": share_path,
            "share_url": share_url,
            "expires_at": ensure_utc(note.expires_at),
        },
        status_code=status.HTTP_201_CREATED,
    )
    apply_sensitive_headers(response)
    return response


@router.post("/notes/{note_id}/revoke")
def revoke_note(
    note_id: str,
    request: Request,
    csrf_token: str | None = Form(None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    validate_csrf_token(request, csrf_token)

    note = db.get(Note, note_id)
    if note is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Note not found",
        )
    if note.owner_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to revoke this note",
        )

    if note.revealed_at is None and note.revoked_at is None:
        note.revoked_at = utc_now()
        note.encrypted_payload = ""
        note.wrapped_dek = ""
        db.add(
            AuditEvent(
                user_id=current_user.id,
                note_id=note.id,
                event_type="note_revoked",
                ip_address=get_client_ip(request),
            )
        )
        db.commit()

    return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/s/{raw_token}", response_class=HTMLResponse)
def reveal_confirm_page(
    raw_token: str,
    request: Request,
    db: Session = Depends(get_db),
) -> HTMLResponse:
    token_hash = hash_token(raw_token)
    note = db.scalar(select(Note).where(Note.token_hash == token_hash))
    now = utc_now()

    if (
        note is None
        or note.revealed_at is not None
        or note.revoked_at is not None
        or ensure_utc(note.expires_at) <= now
    ):
        return render_unavailable(request)

    csrf_token = get_or_create_csrf_token(request)
    response = templates.TemplateResponse(
        request=request,
        name="reveal_confirm.html",
        context={"raw_token": raw_token, "csrf_token": csrf_token},
        status_code=status.HTTP_200_OK,
    )
    set_csrf_cookie(response, csrf_token)
    apply_sensitive_headers(response)
    return response


@router.post("/s/{raw_token}/reveal", response_class=HTMLResponse)
def reveal_note(
    raw_token: str,
    request: Request,
    csrf_token: str | None = Form(None),
    db: Session = Depends(get_db),
) -> HTMLResponse:
    enforce_rate_limit(request, "reveal")
    validate_csrf_token(request, csrf_token)

    token_hash = hash_token(raw_token)
    now = utc_now()

    statement = (
        update(Note)
        .where(
            Note.token_hash == token_hash,
            Note.revealed_at.is_(None),
            Note.revoked_at.is_(None),
            Note.expires_at > now,
        )
        .values(revealed_at=now)
        .returning(Note.id, Note.encrypted_payload, Note.wrapped_dek)
    )
    row = db.execute(statement).first()
    if row is None:
        db.rollback()
        return render_unavailable(request)

    note_id, encrypted_payload, wrapped_dek = row
    plaintext = decrypt_secret(encrypted_payload, wrapped_dek)

    db.execute(
        update(Note)
        .where(Note.id == note_id)
        .values(encrypted_payload="", wrapped_dek="")
    )
    db.add(
        AuditEvent(
            user_id=None,
            note_id=note_id,
            event_type="note_revealed",
            ip_address=get_client_ip(request),
        )
    )
    db.commit()

    response = templates.TemplateResponse(
        request=request,
        name="reveal_secret.html",
        context={"plaintext": plaintext},
        status_code=status.HTTP_200_OK,
    )
    apply_sensitive_headers(response)
    return response
