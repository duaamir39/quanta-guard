from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models import Device
from app.schemas import DeviceResponse

router = APIRouter()


@router.get("/", response_model=list[DeviceResponse])
def list_devices(
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    return (
        db.query(Device)
        .order_by(Device.created_at.desc())
        .all()
    )

@router.post("/{device_id}/revoke", response_model=DeviceResponse)
def revoke_device(
    device_id: str,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    device = (
        db.query(Device)
        .filter(Device.device_id == device_id)
        .first()
    )

    if not device:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    device.is_revoked = True
    db.commit()
    db.refresh(device)

    return device