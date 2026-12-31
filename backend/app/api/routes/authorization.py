from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models import AuthLog
from app.schemas.authorization import (
    AuthorizationRequest,
    AuthorizationResponse,
)
from app.services.authorization import authorize_device
from app.services.session import find_active_session_by_mac_ip

router = APIRouter()


@router.post("/check", response_model=AuthorizationResponse)
def check_authorization(
    request: AuthorizationRequest,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    session = find_active_session_by_mac_ip(
        db=db,
        mac_address=request.mac_address,
        ip_address=request.ip_address,
    )

    if not session:
        db.add(
            AuthLog(
                device_id=None,
                event_type="authorization",
                status="failed",
                reason="no_active_matching_session",
            )
        )
        db.commit()
        raise HTTPException(
            status_code=401,
            detail="No active matching device session",
        )

    result = authorize_device(
        db=db,
        device_id=session.device_id,
        network=request.network,
        port=request.port,
    )

    response = {
        **result,
        "device_id": session.device_id,
    }

    db.add(
        AuthLog(
            device_id=session.device_id,
            event_type="authorization",
            status="success" if result["authorized"] else "failed",
            reason=result["reason"],
        )
    )
    db.commit()

    return response
