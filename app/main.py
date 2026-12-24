from fastapi import FastAPI, status
from fastapi.responses import JSONResponse

from app.db import check_db_connection

app = FastAPI(title="VaultShare")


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
