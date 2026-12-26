from fastapi import Depends, FastAPI, Request, status
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy.orm import Session

from app.auth import SESSION_COOKIE_NAME, read_session_token
from app.db import check_db_connection, get_db
from app.middleware import SecurityHeadersMiddleware
from app.models import User
from app.routes.auth import router as auth_router
from app.routes.notes import router as notes_router

app = FastAPI(title="VaultShare")
app.add_middleware(SecurityHeadersMiddleware)
app.include_router(auth_router)
app.include_router(notes_router)


@app.get("/")
def root(request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    session_token = request.cookies.get(SESSION_COOKIE_NAME)
    if session_token:
        user_id = read_session_token(session_token)
        if user_id and db.get(User, user_id) is not None:
            return RedirectResponse(url="/dashboard", status_code=status.HTTP_303_SEE_OTHER)
    return RedirectResponse(url="/login", status_code=status.HTTP_303_SEE_OTHER)


@app.get("/health")
def health() -> JSONResponse:
    if check_db_connection():
        return JSONResponse(
            status_code=status.HTTP_200_OK,
            content={"status": "ok", "database": "connected"},
        )
    return JSONResponse(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        content={"status": "degraded", "database": "disconnected"},
    )
