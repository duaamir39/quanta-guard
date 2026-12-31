import base64
import binascii
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import stat

from app.core.database import settings
from app.services.protocol import (
    KEK_SIZE,
    ML_DSA_65_PUBLIC_KEY_SIZE,
    ML_DSA_65_SECRET_KEY_SIZE,
)
from app.services.signature import sign_message


@dataclass(frozen=True)
class ServiceIdentity:
    public_key: bytes
    secret_key: bytes
    challenge_kek: bytes

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self.public_key).decode("ascii")

    @property
    def fingerprint_sha256(self) -> str:
        return hashlib.sha256(self.public_key).hexdigest()


_cached_identity: ServiceIdentity | None = None


def reset_identity_cache() -> None:
    global _cached_identity
    _cached_identity = None


def _load_private_key(path_str: str | None) -> bytes:
    if not path_str:
        raise RuntimeError(
            "SERVICE_IDENTITY_PRIVATE_KEY_PATH must be configured."
        )
    path = Path(path_str)
    if not path.is_file():
        raise RuntimeError(
            "Service identity private key file does not exist."
        )
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & 0o077:
        raise RuntimeError(
            "Service identity private key file permissions are too permissive; expected 0600."
        )
    data = path.read_bytes()
    if len(data) != ML_DSA_65_SECRET_KEY_SIZE:
        raise RuntimeError(
            f"Service identity private key must be exactly {ML_DSA_65_SECRET_KEY_SIZE} bytes."
        )
    return data


def _load_public_key(path_str: str | None) -> bytes:
    if not path_str:
        raise RuntimeError(
            "SERVICE_IDENTITY_PUBLIC_KEY_PATH must be configured."
        )
    path = Path(path_str)
    if not path.is_file():
        raise RuntimeError(
            "Service identity public key file does not exist."
        )
    data = path.read_bytes()
    if len(data) != ML_DSA_65_PUBLIC_KEY_SIZE:
        raise RuntimeError(
            f"Service identity public key must be exactly {ML_DSA_65_PUBLIC_KEY_SIZE} bytes."
        )
    return data


def _load_challenge_kek(raw_b64: str | None) -> bytes:
    if not raw_b64:
        raise RuntimeError(
            "CHALLENGE_ENCRYPTION_KEY must be configured."
        )
    try:
        kek = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise RuntimeError(
            "CHALLENGE_ENCRYPTION_KEY must be valid Base64."
        ) from exc
    if len(kek) != KEK_SIZE:
        raise RuntimeError(
            f"CHALLENGE_ENCRYPTION_KEY must decode to exactly {KEK_SIZE} bytes."
        )
    return kek


def load_service_identity() -> ServiceIdentity:
    priv_path = os.environ.get(
        "SERVICE_IDENTITY_PRIVATE_KEY_PATH",
        settings.service_identity_private_key_path,
    )
    pub_path = os.environ.get(
        "SERVICE_IDENTITY_PUBLIC_KEY_PATH",
        settings.service_identity_public_key_path,
    )
    kek_b64 = os.environ.get(
        "CHALLENGE_ENCRYPTION_KEY",
        settings.challenge_encryption_key,
    )
    return ServiceIdentity(
        public_key=_load_public_key(pub_path),
        secret_key=_load_private_key(priv_path),
        challenge_kek=_load_challenge_kek(kek_b64),
    )


def get_service_identity() -> ServiceIdentity:
    global _cached_identity
    if _cached_identity is None:
        _cached_identity = load_service_identity()
    return _cached_identity


def sign_challenge_transcript(transcript: bytes) -> bytes:
    identity = get_service_identity()
    return sign_message(transcript, identity.secret_key)


def get_challenge_kek() -> bytes:
    return get_service_identity().challenge_kek


def get_service_public_key_info() -> dict[str, str]:
    identity = get_service_identity()
    return {
        "algorithm": "ML-DSA-65",
        "public_key": identity.public_key_b64,
        "fingerprint_sha256": identity.fingerprint_sha256,
    }
