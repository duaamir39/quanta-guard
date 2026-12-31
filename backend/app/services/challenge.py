import base64
from datetime import datetime, timedelta, timezone
import secrets
import uuid

from sqlalchemy.orm import Session

from app.core.database import settings
from app.models import AuthChallenge
from app.services.identity import get_challenge_kek, sign_challenge_transcript
from app.services.key_exchange import generate_keypair
from app.services.protocol import (
    CHALLENGE_NONCE_SIZE,
    build_challenge_transcript,
    wrap_kem_secret_key,
)


def create_challenge(db: Session, device_id: str) -> tuple[AuthChallenge, bytes]:
    challenge_id = str(uuid.uuid4())
    nonce_bytes = secrets.token_bytes(CHALLENGE_NONCE_SIZE)
    nonce_b64 = base64.b64encode(nonce_bytes).decode("ascii")

    kem_public_key, kem_secret_key = generate_keypair()
    kek = get_challenge_kek()
    wrapped_sk = wrap_kem_secret_key(
        kek=kek,
        kem_secret_key=kem_secret_key,
        device_id=device_id,
        challenge_id=challenge_id,
    )

    ttl = max(1, settings.challenge_ttl_seconds)
    expires_at = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(seconds=ttl)
    expires_at_unix = int(expires_at.timestamp())

    transcript = build_challenge_transcript(
        device_id=device_id,
        challenge_id=challenge_id,
        nonce=nonce_bytes,
        kem_public_key=kem_public_key,
        expires_at_unix=expires_at_unix,
    )
    service_signature = sign_challenge_transcript(transcript)

    challenge = AuthChallenge(
        challenge_id=challenge_id,
        device_id=device_id,
        nonce=nonce_b64,
        kem_public_key=kem_public_key,
        kem_secret_key_enc=wrapped_sk,
        expires_at_unix=expires_at_unix,
        expires_at=expires_at,
    )

    db.add(challenge)
    db.commit()
    db.refresh(challenge)

    return challenge, service_signature
