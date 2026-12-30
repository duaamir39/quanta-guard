import secrets
from datetime import datetime, timedelta, timezone
from sqlalchemy.orm import Session
from app.models import AuthChallenge


def create_challenge(db: Session, device_id: str):
    nonce = secrets.token_hex(32)

    challenge = AuthChallenge(
        device_id=device_id,
        nonce=nonce,
        expires_at=datetime.now(timezone.utc) + timedelta(seconds=60),
    )

    db.add(challenge)
    db.commit()
    db.refresh(challenge)

    return challenge

def verify_challenge(db: Session, device_id: str, nonce: str):
    challenge = (
        db.query(AuthChallenge)
        .filter(
            AuthChallenge.device_id == device_id,
            AuthChallenge.nonce == nonce,
        )
        .with_for_update()
        .first()
    )

    if not challenge:
        return False

    now = datetime.now(timezone.utc)

    if challenge.used_at is not None:
        return False

    if challenge.expires_at <= now:
        return False

    challenge.used_at = now
    db.commit()

    return True