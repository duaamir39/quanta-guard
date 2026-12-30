from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models import Device, AuthLog
from app.services.challenge import create_challenge, verify_challenge
from app.services.signature import verify_signature
from app.schemas import ChallengeResponse, AuthenticationRequest, AuthenticationResponse
import base64

router = APIRouter()


@router.post(
    "/challenge/{device_id}",
    response_model=ChallengeResponse,
)
def generate_device_challenge(
    device_id: str,
    db: Session = Depends(get_db),
):
    device = (
        db.query(Device)
        .filter(
            Device.device_id == device_id,
            Device.is_approved == True,
            Device.is_revoked == False,
        )
        .first()
    )

    if not device:
        raise HTTPException(
            status_code=403,
            detail="Device not approved or revoked",
        )

    challenge = create_challenge(db, device_id)

    return challenge

def log_auth_attempt(
    db: Session,
    device_id: str | None,
    status: str,
    reason: str | None = None,
):
    db.add(
        AuthLog(
            device_id=device_id,
            event_type="authentication",
            status=status,
            reason=reason,
        )
    )
    db.commit()


@router.post(
    "/verify",
    response_model=AuthenticationResponse,
)
def authenticate_device(
    request: AuthenticationRequest,
    db: Session = Depends(get_db),
):
    device = (
        db.query(Device)
        .filter(Device.device_id == request.device_id)
        .first()
    )

    if not device:
        log_auth_attempt(
            db, None, "failed", "Unknown device: " + request.device_id
        )
        raise HTTPException(403, "Unknown device")

    if not device.is_approved or device.is_revoked:
        log_auth_attempt(
            db, device.device_id, "failed",
            "Device not approved or revoked",
        )
        raise HTTPException(403, "Device not authorized")

    if not verify_challenge(db, request.device_id, request.nonce):
        log_auth_attempt(
            db, device.device_id, "failed",
            "Invalid, expired or reused challenge",
        )
        raise HTTPException(
            401, "Invalid, expired or reused challenge"
        )

    try:
        signature = base64.b64decode(
            request.signature,
            validate=True,
        )
        public_key = base64.b64decode(
            device.public_key,
            validate=True,
        )
    except Exception:
        log_auth_attempt(
            db, device.device_id, "failed",
            "Invalid Base64 encoding",
        )
        raise HTTPException(
            400, "Invalid signature or public key encoding"
        )

    valid = verify_signature(
        request.nonce.encode("utf-8"),
        signature,
        public_key,
    )

    if not valid:
        log_auth_attempt(
            db, device.device_id, "failed",
            "Invalid ML-DSA signature",
        )
        raise HTTPException(401, "Invalid device signature")

    log_auth_attempt(
        db, device.device_id, "success"
    )

    return AuthenticationResponse(
        authenticated=True,
        message="Device authenticated successfully",
    )