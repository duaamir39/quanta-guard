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

    if not device or not device.is_approved or device.is_revoked:
        raise HTTPException(
            status_code=403,
            detail="Device not authorized",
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
        raise HTTPException(
            status_code=400,
            detail="Invalid signature or public key encoding",
        )

    if not verify_challenge(db, request.device_id, request.nonce):
        raise HTTPException(
            status_code=401,
            detail="Invalid, expired or reused challenge",
        )

    valid = verify_signature(
        request.nonce.encode("utf-8"),
        signature,
        public_key,
    )

    log = AuthLog(
        device_id=request.device_id,
        event_type="authentication",
        status="success" if valid else "failed",
        reason=None if valid else "Invalid ML-DSA signature",
    )

    db.add(log)
    db.commit()

    if not valid:
        raise HTTPException(
            status_code=401,
            detail="Invalid device signature",
        )

    return AuthenticationResponse(
        authenticated=True,
        message="Device authenticated successfully",
    )