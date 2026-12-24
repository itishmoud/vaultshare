from fastapi import FastAPI, status
from fastapi.responses import JSONResponse

from app.db import check_db_connection
from app.routes.auth import router as auth_router
from app.routes.notes import router as notes_router

app = FastAPI(title="VaultShare")
app.include_router(auth_router)
app.include_router(notes_router)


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
