from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models import Device, EnrollmentCode, EnrollmentRequest
from app.schemas import (
    DeviceResponse,
    EnrollmentApproveRequest,
    EnrollmentCreate,
    EnrollmentPreRegisterRequest,
    EnrollmentPreRegisterResponse,
    EnrollmentRejectRequest,
    EnrollmentResponse,
)

router = APIRouter()


def _hash_enrollment_code(code: str) -> str:
    return hashlib.sha256(code.encode("utf-8")).hexdigest()


@router.get("/", response_model=list[EnrollmentResponse])
def list_enrollments(
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    return (
        db.query(EnrollmentRequest)
        .order_by(EnrollmentRequest.created_at.desc())
        .all()
    )


@router.post(
    "/pre-register",
    response_model=EnrollmentPreRegisterResponse,
    status_code=201,
)
def pre_register_device(
    payload: EnrollmentPreRegisterRequest,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    existing_device = (
        db.query(Device)
        .filter(Device.device_id == payload.device_id)
        .first()
    )
    if existing_device:
        raise HTTPException(
            status_code=409,
            detail="Device is already registered",
        )

    now = datetime.now(timezone.utc)

    # Invalidate any previously issued unused codes for this device_id.
    (
        db.query(EnrollmentCode)
        .filter(
            EnrollmentCode.device_id == payload.device_id,
            EnrollmentCode.used_at.is_(None),
        )
        .update({"used_at": now}, synchronize_session=False)
    )

    raw_code = secrets.token_urlsafe(32)
    expires_at = now + timedelta(seconds=payload.expires_in_seconds)

    record = EnrollmentCode(
        device_id=payload.device_id,
        code_hash=_hash_enrollment_code(raw_code),
        expires_at=expires_at,
    )
    db.add(record)

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Could not generate unique enrollment code",
        )

    return EnrollmentPreRegisterResponse(
        device_id=payload.device_id,
        enrollment_code=raw_code,
        expires_at=expires_at,
    )


@router.post("/", response_model=EnrollmentResponse, status_code=201)
def create_enrollment(
    enrollment: EnrollmentCreate,
    db: Session = Depends(get_db),
):
    now = datetime.now(timezone.utc)
    code_hash = _hash_enrollment_code(enrollment.enrollment_code)

    code_record = (
        db.query(EnrollmentCode)
        .filter(
            EnrollmentCode.device_id == enrollment.device_id,
            EnrollmentCode.code_hash == code_hash,
        )
        .with_for_update()
        .first()
    )

    if (
        not code_record
        or not hmac.compare_digest(code_record.code_hash, code_hash)
        or code_record.used_at is not None
        or code_record.expires_at <= now
    ):
        db.rollback()
        raise HTTPException(
            status_code=403,
            detail="Invalid, expired, or already used enrollment code",
        )

    existing_device = (
        db.query(Device)
        .filter(Device.device_id == enrollment.device_id)
        .first()
    )
    if existing_device:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Device is already registered",
        )

    existing = (
        db.query(EnrollmentRequest)
        .filter(EnrollmentRequest.device_id == enrollment.device_id)
        .with_for_update()
        .first()
    )

    if existing:
        if existing.status != "rejected":
            db.rollback()
            raise HTTPException(
                status_code=409,
                detail="Enrollment request already exists",
            )
        existing.device_name = enrollment.device_name
        existing.public_key = enrollment.public_key
        existing.status = "pending"
        existing.rejection_reason = None
        target_request = existing
    else:
        target_request = EnrollmentRequest(
            device_id=enrollment.device_id,
            device_name=enrollment.device_name,
            public_key=enrollment.public_key,
            status="pending",
            rejection_reason=None,
        )
        db.add(target_request)

    code_record.used_at = now

    try:
        db.commit()
        db.refresh(target_request)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Enrollment request already exists",
        )
    except Exception:
        db.rollback()
        raise

    return target_request


@router.post("/{enrollment_id}/approve", response_model=DeviceResponse)
def approve_enrollment(
    enrollment_id: int,
    payload: EnrollmentApproveRequest,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    request = (
        db.query(EnrollmentRequest)
        .filter(EnrollmentRequest.id == enrollment_id)
        .with_for_update()
        .first()
    )

    if not request:
        raise HTTPException(
            status_code=404,
            detail="Enrollment request not found",
        )

    if request.status != "pending":
        raise HTTPException(
            status_code=409,
            detail="Enrollment request is not pending",
        )

    device = Device(
        device_id=request.device_id,
        device_name=request.device_name,
        public_key=request.public_key,
        role=payload.role,
        is_approved=True,
        is_revoked=False,
    )

    request.status = "approved"
    db.add(device)

    try:
        db.commit()
        db.refresh(device)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Device is already registered",
        )

    return device


@router.post("/{enrollment_id}/reject", response_model=EnrollmentResponse)
def reject_enrollment(
    enrollment_id: int,
    payload: EnrollmentRejectRequest | None = None,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    request = (
        db.query(EnrollmentRequest)
        .filter(EnrollmentRequest.id == enrollment_id)
        .with_for_update()
        .first()
    )

    if not request:
        raise HTTPException(
            status_code=404,
            detail="Enrollment request not found",
        )

    if request.status != "pending":
        raise HTTPException(
            status_code=409,
            detail="Enrollment request is not pending",
        )

    request.status = "rejected"
    request.rejection_reason = payload.reason if payload else None
    db.commit()
    db.refresh(request)

    return request
