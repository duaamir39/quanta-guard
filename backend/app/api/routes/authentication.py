import base64
from datetime import datetime, timedelta, timezone
import logging
import secrets
import uuid

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.database import get_db, settings
from app.models import AuthChallenge, AuthLog, AuthSession, Device
from app.schemas import (
    AuthenticationRequest,
    AuthenticationResponse,
    ChallengeResponse,
    ServiceIdentityResponse,
)
from app.services.challenge import create_challenge
from app.services.identity import get_challenge_kek, get_service_public_key_info
from app.services.key_exchange import decapsulate
from app.services.protocol import (
    build_challenge_transcript,
    build_response_transcript,
    derive_protocol_keys,
    encrypt_session_token,
    unwrap_kem_secret_key,
    verify_key_confirmation,
)
from app.services.session import acquire_mac_ip_advisory_locks, hash_session_token
from app.services.signature import verify_signature

router = APIRouter()
logger = logging.getLogger(__name__)


def log_auth_attempt(
    db: Session,
    device_id: str | None,
    status: str,
    reason: str | None = None,
) -> None:
    db.add(
        AuthLog(
            device_id=device_id,
            event_type="authentication",
            status=status,
            reason=reason,
        )
    )
    db.commit()


@router.get(
    "/service-identity",
    response_model=ServiceIdentityResponse,
)
def read_service_identity():
    return get_service_public_key_info()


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
            Device.is_approved.is_(True),
            Device.is_revoked.is_(False),
        )
        .first()
    )

    if not device:
        raise HTTPException(
            status_code=403,
            detail="Device not authorized",
        )

    challenge, service_signature = create_challenge(db, device_id)

    return ChallengeResponse(
        device_id=challenge.device_id,
        challenge_id=challenge.challenge_id,
        nonce=challenge.nonce,
        kem_public_key=base64.b64encode(challenge.kem_public_key).decode("ascii"),
        expires_at_unix=challenge.expires_at_unix,
        expires_at=challenge.expires_at,
        service_signature=base64.b64encode(service_signature).decode("ascii"),
    )


@router.post(
    "/verify",
    response_model=AuthenticationResponse,
)
def authenticate_device(
    request: AuthenticationRequest,
    db: Session = Depends(get_db),
):
    # Step 2: non-mutating pre-read of device and challenge.
    device = (
        db.query(Device)
        .filter(Device.device_id == request.device_id)
        .first()
    )

    if not device:
        log_auth_attempt(db, None, "failed", f"Unknown device: {request.device_id}")
        raise HTTPException(status_code=403, detail="Device not authorized")

    if not device.is_approved or device.is_revoked:
        log_auth_attempt(db, device.device_id, "failed", "Device not approved or revoked")
        raise HTTPException(status_code=403, detail="Device not authorized")

    challenge = (
        db.query(AuthChallenge)
        .filter(
            AuthChallenge.challenge_id == request.challenge_id,
            AuthChallenge.device_id == request.device_id,
        )
        .first()
    )

    now = datetime.now(timezone.utc)

    if (
        not challenge
        or challenge.used_at is not None
        or challenge.kem_secret_key_enc is None
    ):
        log_auth_attempt(
            db,
            device.device_id,
            "failed",
            "Missing or already used challenge",
        )
        raise HTTPException(status_code=401, detail="Authentication failed")

    if challenge.expires_at <= now:
        challenge.kem_secret_key_enc = None
        db.add(
            AuthLog(
                device_id=device.device_id,
                event_type="authentication",
                status="failed",
                reason="challenge_expired",
            )
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Authentication failed")

    # Step 3: reconstruct C and R strictly from server-stored challenge values.
    try:
        nonce_bytes = base64.b64decode(challenge.nonce, validate=True)
        kem_ciphertext = base64.b64decode(request.kem_ciphertext, validate=True)
        device_signature = base64.b64decode(request.device_signature, validate=True)
        device_public_key = base64.b64decode(device.public_key, validate=True)
        confirmation_nonce = base64.b64decode(request.confirmation_nonce, validate=True)
        confirmation_ciphertext = base64.b64decode(
            request.confirmation_ciphertext,
            validate=True,
        )
        challenge_transcript = build_challenge_transcript(
            device_id=challenge.device_id,
            challenge_id=challenge.challenge_id,
            nonce=nonce_bytes,
            kem_public_key=challenge.kem_public_key,
            expires_at_unix=challenge.expires_at_unix,
        )
        response_transcript = build_response_transcript(
            challenge_transcript=challenge_transcript,
            kem_ciphertext=kem_ciphertext,
            mac_address=request.mac_address,
            ip_address=request.ip_address,
        )
    except Exception:
        logger.exception("Failed to decode or construct authentication transcript")
        log_auth_attempt(db, device.device_id, "failed", "transcript_decode_error")
        raise HTTPException(status_code=401, detail="Authentication failed")

    # Step 4: verify device ML-DSA-65 signature FIRST before locking/consuming.
    if not verify_signature(response_transcript, device_signature, device_public_key):
        log_auth_attempt(db, device.device_id, "failed", "invalid_signature")
        raise HTTPException(status_code=401, detail="Authentication failed")

    # Step 5: lock Device first, then AuthChallenge (using populate_existing() so
    # SQLAlchemy never serves cached values), and atomically consume the nonce.
    locked_device = (
        db.query(Device)
        .filter(Device.device_id == request.device_id)
        .populate_existing()
        .with_for_update()
        .first()
    )
    if not locked_device or not locked_device.is_approved or locked_device.is_revoked:
        db.rollback()
        log_auth_attempt(
            db,
            locked_device.device_id if locked_device else None,
            "failed",
            "Device revoked or unapproved during verification",
        )
        raise HTTPException(status_code=403, detail="Device not authorized")

    locked_challenge = (
        db.query(AuthChallenge)
        .filter(
            AuthChallenge.challenge_id == request.challenge_id,
            AuthChallenge.device_id == request.device_id,
        )
        .populate_existing()
        .with_for_update()
        .first()
    )

    now = datetime.now(timezone.utc)

    if (
        not locked_challenge
        or locked_challenge.used_at is not None
        or locked_challenge.kem_secret_key_enc is None
    ):
        db.rollback()
        log_auth_attempt(
            db,
            locked_device.device_id,
            "failed",
            "challenge_reused_concurrent",
        )
        raise HTTPException(status_code=401, detail="Authentication failed")

    if locked_challenge.expires_at <= now:
        locked_challenge.kem_secret_key_enc = None
        db.add(
            AuthLog(
                device_id=locked_device.device_id,
                event_type="authentication",
                status="failed",
                reason="challenge_expired",
            )
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Authentication failed")

    wrapped_kem_sk = bytes(locked_challenge.kem_secret_key_enc)
    locked_challenge.used_at = now
    locked_challenge.kem_secret_key_enc = None
    db.flush()

    # Step 6: unwrap KEM secret, decapsulate, derive HKDF keys, verify key confirmation.
    secret_buf: bytearray | None = None
    try:
        kek = get_challenge_kek()
        secret_buf = unwrap_kem_secret_key(
            kek=kek,
            wrapped=wrapped_kem_sk,
            device_id=locked_device.device_id,
            challenge_id=locked_challenge.challenge_id,
        )
        shared_secret = decapsulate(kem_ciphertext, bytes(secret_buf))
        k_confirm, k_session_delivery = derive_protocol_keys(
            shared_secret=shared_secret,
            response_transcript=response_transcript,
        )
        confirmed = verify_key_confirmation(
            k_confirm=k_confirm,
            confirmation_nonce=confirmation_nonce,
            confirmation_ciphertext=confirmation_ciphertext,
            device_id=locked_device.device_id,
            challenge_id=locked_challenge.challenge_id,
        )
    except Exception:
        logger.exception("KEM decapsulation or key confirmation error")
        confirmed = False
    finally:
        if secret_buf is not None:
            for i in range(len(secret_buf)):
                secret_buf[i] = 0

    if not confirmed:
        # Commit consumption + KEM secret deletion to resist decapsulation-oracle retries.
        db.add(
            AuthLog(
                device_id=locked_device.device_id,
                event_type="authentication",
                status="failed",
                reason="key_confirmation_failed",
            )
        )
        db.commit()
        raise HTTPException(status_code=401, detail="Authentication failed")

    # Step 7: enforce single active session per MAC and per IP.
    acquire_mac_ip_advisory_locks(db, request.mac_address, request.ip_address)

    # Mark expired unrevoked sessions matching this MAC/IP as revoked so partial
    # unique indexes remain consistent.
    (
        db.query(AuthSession)
        .filter(
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at <= now,
            or_(
                AuthSession.mac_address == request.mac_address,
                AuthSession.ip_address == request.ip_address,
            ),
        )
        .update({"revoked_at": now}, synchronize_session=False)
    )
    db.flush()

    conflicting_sessions = (
        db.query(AuthSession)
        .filter(
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > now,
            or_(
                AuthSession.mac_address == request.mac_address,
                AuthSession.ip_address == request.ip_address,
            ),
        )
        .all()
    )

    if any(s.device_id != locked_device.device_id for s in conflicting_sessions):
        db.add(
            AuthLog(
                device_id=locked_device.device_id,
                event_type="authentication",
                status="failed",
                reason="mac_or_ip_already_claimed",
            )
        )
        db.commit()
        raise HTTPException(
            status_code=409,
            detail="MAC or IP address already in use",
        )

    # A new login by the same device revokes its previous active session(s).
    (
        db.query(AuthSession)
        .filter(
            AuthSession.device_id == locked_device.device_id,
            AuthSession.revoked_at.is_(None),
        )
        .update({"revoked_at": now}, synchronize_session=False)
    )
    db.flush()

    # Step 8: issue encrypted session token and commit atomically.
    session_token = secrets.token_urlsafe(32)
    session_ttl = max(60, min(3600, settings.session_ttl_seconds))
    session_expires_at = now.replace(microsecond=0) + timedelta(seconds=session_ttl)
    session_expires_at_unix = int(session_expires_at.timestamp())

    session_nonce, session_ciphertext = encrypt_session_token(
        k_session_delivery=k_session_delivery,
        session_token=session_token,
        device_id=locked_device.device_id,
        challenge_id=locked_challenge.challenge_id,
    )

    db.add(
        AuthSession(
            session_id=str(uuid.uuid4()),
            device_id=locked_device.device_id,
            mac_address=request.mac_address,
            ip_address=request.ip_address,
            challenge_id=locked_challenge.challenge_id,
            token_hash=hash_session_token(session_token),
            issued_at=now,
            expires_at=session_expires_at,
        )
    )
    db.add(
        AuthLog(
            device_id=locked_device.device_id,
            event_type="authentication",
            status="success",
        )
    )
    db.commit()

    return AuthenticationResponse(
        authenticated=True,
        session_nonce=base64.b64encode(session_nonce).decode("ascii"),
        session_ciphertext=base64.b64encode(session_ciphertext).decode("ascii"),
        session_expires_at_unix=session_expires_at_unix,
        session_expires_at=session_expires_at,
        message="Device authenticated successfully",
    )
