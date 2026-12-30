import secrets

from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader

from app.core.database import settings

admin_header = APIKeyHeader(
    name="X-Admin-Token",
    auto_error=False,
)


def verify_admin_token(token: str | None = Depends(admin_header)):
    if not token or not secrets.compare_digest(
        token,
        settings.admin_api_token
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing admin token",
        )

    return True
