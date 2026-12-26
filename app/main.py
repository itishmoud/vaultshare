from fastapi import Depends, FastAPI, Response, status
from fastapi.responses import JSONResponse, RedirectResponse

from app.auth import get_optional_current_user
from app.db import check_db_connection
from app.middleware import SecurityHeadersMiddleware
from app.models import User
from app.routes.auth import router as auth_router
from app.routes.notes import router as notes_router

FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect width="64" height="64" rx="14" fill="#0f172a"/>'
    '<path d="M32 14a10 10 0 0 0-10 10v6h-4a4 4 0 0 0-4 4v14a4 4 0 0 0 4 4h28a4 4 0 0 0 4-4V34a4 4 0 0 0-4-4h-4v-6a10 10 0 0 0-10-10zm-5 16v-6a5 5 0 0 1 10 0v6H27z" fill="#38bdf8"/>'
    "</svg>"
)

app = FastAPI(title="VaultShare")
app.add_middleware(SecurityHeadersMiddleware)
app.include_router(auth_router)
app.include_router(notes_router)


@app.get("/favicon.ico", include_in_schema=False)
def favicon() -> Response:
    return Response(content=FAVICON_SVG, media_type="image/svg+xml")


@app.get("/")
def root(current_user: User | None = Depends(get_optional_current_user)) -> RedirectResponse:
    if current_user is not None:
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
