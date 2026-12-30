
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models import Device, AuthLog
from app.schemas.authorization import (
    AuthorizationRequest,
    AuthorizationResponse,
)
from app.services.authorization import authorize_device

router = APIRouter()


@router.post("/check", response_model=AuthorizationResponse)
def check_authorization(
    request: AuthorizationRequest,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    result = authorize_device(
        db=db,
        device_id=request.device_id,
        network=request.network,
        port=request.port,
    )

    device = (
        db.query(Device)
        .filter(Device.device_id == request.device_id)
        .first()
    )

    log = AuthLog(
        device_id=device.device_id if device else None,
        event_type="authorization",
        status="success" if result["authorized"] else "failed",
        reason=result["reason"],
    )

    db.add(log)
    db.commit()

    return result
