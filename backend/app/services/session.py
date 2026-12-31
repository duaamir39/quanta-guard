from datetime import datetime, timedelta, timezone
import hashlib
import struct

from sqlalchemy import or_, text
from sqlalchemy.orm import Session

from app.models.auth_challenge import AuthChallenge
from app.models.auth_session import AuthSession


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _advisory_lock_key(label: str) -> int:
    digest = hashlib.sha256(label.encode("utf-8")).digest()
    return struct.unpack(">q", digest[:8])[0]


def acquire_mac_ip_advisory_locks(
    db: Session,
    mac_address: str,
    ip_address: str,
) -> None:
    keys = sorted(
        {
            _advisory_lock_key(f"mac:{mac_address}"),
            _advisory_lock_key(f"ip:{ip_address}"),
        }
    )
    for key in keys:
        db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": key})


def revoke_device_sessions_and_challenges(
    db: Session,
    device_id: str,
    now: datetime | None = None,
) -> None:
    ts = now or datetime.now(timezone.utc)
    (
        db.query(AuthSession)
        .filter(
            AuthSession.device_id == device_id,
            AuthSession.revoked_at.is_(None),
        )
        .update({"revoked_at": ts}, synchronize_session=False)
    )
    (
        db.query(AuthChallenge)
        .filter(
            AuthChallenge.device_id == device_id,
            or_(
                AuthChallenge.used_at.is_(None),
                AuthChallenge.kem_secret_key_enc.is_not(None),
            ),
        )
        .update(
            {"used_at": ts, "kem_secret_key_enc": None},
            synchronize_session=False,
        )
    )


def find_active_session_by_mac_ip(
    db: Session,
    mac_address: str,
    ip_address: str,
    now: datetime | None = None,
) -> AuthSession | None:
    ts = now or datetime.now(timezone.utc)
    return (
        db.query(AuthSession)
        .filter(
            AuthSession.mac_address == mac_address,
            AuthSession.ip_address == ip_address,
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > ts,
        )
        .first()
    )


def scrub_expired_challenge_secrets(
    db: Session,
    now: datetime | None = None,
) -> int:
    ts = now or datetime.now(timezone.utc)
    updated = (
        db.query(AuthChallenge)
        .filter(
            AuthChallenge.expires_at <= ts,
            AuthChallenge.kem_secret_key_enc.is_not(None),
        )
        .update({"kem_secret_key_enc": None}, synchronize_session=False)
    )
    db.commit()
    return updated


def purge_expired_challenges(
    db: Session,
    retention_seconds: int = 3600,
    now: datetime | None = None,
) -> int:
    ts = now or datetime.now(timezone.utc)
    purge_before = ts - timedelta(seconds=retention_seconds)

    # First ensure all expired challenges have their wrapped KEM secret cleared.
    db.execute(
        text(
            """
            UPDATE auth_challenges
            SET kem_secret_key_enc = NULL
            WHERE expires_at <= :now
              AND kem_secret_key_enc IS NOT NULL
            """
        ),
        {"now": ts},
    )

    # Delete only expired rows past the retention window that are not referenced
    # by any active session. Ended sessions detach cleanly via ON DELETE SET NULL.
    result = db.execute(
        text(
            """
            DELETE FROM auth_challenges c
            WHERE c.expires_at < :purge_before
              AND NOT EXISTS (
                SELECT 1
                FROM auth_sessions s
                WHERE s.challenge_id = c.challenge_id
                  AND s.revoked_at IS NULL
                  AND s.expires_at > :now
              )
            """
        ),
        {"purge_before": purge_before, "now": ts},
    )
    db.commit()
    return result.rowcount or 0
