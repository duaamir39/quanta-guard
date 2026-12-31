from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models import Device
from app.schemas import DeviceReEnrollRequest, DeviceResponse, DeviceRoleUpdate
from app.services.session import revoke_device_sessions_and_challenges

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
        .populate_existing()
        .with_for_update()
        .first()
    )

    if not device:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    now = datetime.now(timezone.utc)
    device.is_revoked = True
    revoke_device_sessions_and_challenges(db, device_id, now=now)
    db.commit()
    db.refresh(device)

    return device


@router.patch("/{device_id}/role", response_model=DeviceResponse)
def update_device_role(
    device_id: str,
    payload: DeviceRoleUpdate,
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

    device.role = payload.role
    db.commit()
    db.refresh(device)

    return device


@router.post("/{device_id}/re-enroll", response_model=DeviceResponse)
def re_enroll_revoked_device(
    device_id: str,
    payload: DeviceReEnrollRequest,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    device = (
        db.query(Device)
        .filter(Device.device_id == device_id)
        .populate_existing()
        .with_for_update()
        .first()
    )

    if not device:
        raise HTTPException(
            status_code=404,
            detail="Device not found",
        )

    if not device.is_revoked:
        raise HTTPException(
            status_code=409,
            detail="Only revoked devices can be re-enrolled",
        )

    now = datetime.now(timezone.utc)

    device.public_key = payload.public_key
    device.is_revoked = False
    device.is_approved = True
    if payload.role is not None:
        device.role = payload.role

    # Revoke any active sessions and invalidate/scrub unused challenges from the previous key.
    revoke_device_sessions_and_challenges(db, device_id, now=now)

    db.commit()
    db.refresh(device)

    return device