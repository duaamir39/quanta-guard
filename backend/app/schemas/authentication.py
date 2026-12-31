import base64
import binascii
from datetime import datetime
import uuid

from pydantic import BaseModel, Field, field_validator

from app.schemas.validators import validate_non_blank
from app.services.protocol import (
    GCM_NONCE_SIZE,
    ML_DSA_65_SIGNATURE_SIZE,
    ML_KEM_768_CIPHERTEXT_SIZE,
    normalize_ip,
    normalize_mac,
)


def _decode_strict_b64(value: str, field_name: str, exact_len: int | None = None) -> str:
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"{field_name} must be valid Base64") from exc
    if exact_len is not None and len(decoded) != exact_len:
        raise ValueError(f"{field_name} must decode to exactly {exact_len} bytes")
    return value


class AuthenticationRequest(BaseModel):
    device_id: str = Field(min_length=1, max_length=100)
    challenge_id: str = Field(min_length=36, max_length=36)
    mac_address: str = Field(min_length=17, max_length=17)
    ip_address: str = Field(min_length=2, max_length=45)
    kem_ciphertext: str = Field(min_length=1, max_length=2048)
    device_signature: str = Field(min_length=1, max_length=5000)
    confirmation_nonce: str = Field(min_length=1, max_length=32)
    confirmation_ciphertext: str = Field(min_length=1, max_length=1024)

    @field_validator("device_id")
    @classmethod
    def check_device_id(cls, value: str) -> str:
        return validate_non_blank(value, "device_id", 100)

    @field_validator("challenge_id")
    @classmethod
    def check_challenge_id(cls, value: str) -> str:
        try:
            parsed = uuid.UUID(value)
        except ValueError as exc:
            raise ValueError("challenge_id must be a valid canonical UUID") from exc
        if str(parsed) != value:
            raise ValueError("challenge_id must be lowercase canonical UUID")
        return value

    @field_validator("mac_address")
    @classmethod
    def check_mac(cls, value: str) -> str:
        return normalize_mac(value)

    @field_validator("ip_address")
    @classmethod
    def check_ip(cls, value: str) -> str:
        return normalize_ip(value)

    @field_validator("kem_ciphertext")
    @classmethod
    def check_kem_ciphertext(cls, value: str) -> str:
        return _decode_strict_b64(value, "kem_ciphertext", ML_KEM_768_CIPHERTEXT_SIZE)

    @field_validator("device_signature")
    @classmethod
    def check_device_signature(cls, value: str) -> str:
        return _decode_strict_b64(value, "device_signature", ML_DSA_65_SIGNATURE_SIZE)

    @field_validator("confirmation_nonce")
    @classmethod
    def check_confirmation_nonce(cls, value: str) -> str:
        return _decode_strict_b64(value, "confirmation_nonce", GCM_NONCE_SIZE)

    @field_validator("confirmation_ciphertext")
    @classmethod
    def check_confirmation_ciphertext(cls, value: str) -> str:
        return _decode_strict_b64(value, "confirmation_ciphertext")


class AuthenticationResponse(BaseModel):
    authenticated: bool
    session_nonce: str
    session_ciphertext: str
    session_expires_at_unix: int
    session_expires_at: datetime
    message: str
