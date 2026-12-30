from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError

from app.core.database import get_db
from app.core.security import verify_admin_token
from app.models import EnrollmentRequest, Device
from app.schemas import EnrollmentCreate, EnrollmentResponse, DeviceResponse

router = APIRouter()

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

@router.post("/", response_model=EnrollmentResponse, status_code=201)
def create_enrollment(
    enrollment: EnrollmentCreate,
    db: Session = Depends(get_db),
):
    existing = (
        db.query(EnrollmentRequest)
        .filter(
            EnrollmentRequest.device_id == enrollment.device_id
        )
        .first()
    )

    if existing:
        raise HTTPException(
            status_code=409,
            detail="Enrollment request already exists",
        )

    new_request = EnrollmentRequest(
        device_id=enrollment.device_id,
        device_name=enrollment.device_name,
        public_key=enrollment.public_key,
        status="pending",
    )

    db.add(new_request)

    try:
        db.commit()
        db.refresh(new_request)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Enrollment request already exists",
        )

    return new_request

@router.post("/{enrollment_id}/approve", response_model=DeviceResponse)
def approve_enrollment(
    enrollment_id: int,
    db: Session = Depends(get_db),
    is_admin: bool = Depends(verify_admin_token),
):
    request = db.query(EnrollmentRequest).filter(
        EnrollmentRequest.id == enrollment_id
    ).first()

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
