import hmac
import ipaddress
import os
import re
import struct

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PROTOCOL_LABEL = b"QuantaGuard-Auth-v1"
INFO_CONFIRM = b"QuantaGuard-Auth-v1|key-confirm"
INFO_SESSION_DELIVERY = b"QuantaGuard-Auth-v1|session-delivery"
LABEL_KEM_WRAP = b"QuantaGuard-Auth-v1|kem-wrap"
LABEL_CONFIRM = b"QuantaGuard-Auth-v1|confirm"
LABEL_SESSION = b"QuantaGuard-Auth-v1|session"
LABEL_CLIENT_CONFIRM = b"client-confirm"

ML_DSA_65_PUBLIC_KEY_SIZE = 1952
ML_DSA_65_SECRET_KEY_SIZE = 4032
ML_DSA_65_SIGNATURE_SIZE = 3309

ML_KEM_768_PUBLIC_KEY_SIZE = 1184
ML_KEM_768_SECRET_KEY_SIZE = 2400
ML_KEM_768_CIPHERTEXT_SIZE = 1088
ML_KEM_768_SHARED_SECRET_SIZE = 32

CHALLENGE_NONCE_SIZE = 32
GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16
KEK_SIZE = 32

_MAC_RE = re.compile(r"^[0-9a-f]{2}(:[0-9a-f]{2}){5}$")


def length_prefix(data: bytes) -> bytes:
    """Encode raw bytes with a 4-byte unsigned big-endian length prefix."""
    return struct.pack(">I", len(data)) + data


def normalize_mac(mac_address: str) -> str:
    candidate = mac_address.strip().lower()
    if not _MAC_RE.fullmatch(candidate):
        raise ValueError("Invalid MAC address; expected format aa:bb:cc:dd:ee:ff")
    return candidate


def mac_to_bytes(mac_address: str) -> bytes:
    canonical = normalize_mac(mac_address)
    return bytes.fromhex(canonical.replace(":", ""))


def normalize_ip(ip_address: str) -> str:
    candidate = ip_address.strip()
    if "%" in candidate or "/" in candidate:
        raise ValueError("Invalid IP address")
    ip_obj = ipaddress.ip_address(candidate)
    return str(ip_obj)


def ip_to_bytes(ip_address: str) -> bytes:
    canonical = normalize_ip(ip_address)
    return ipaddress.ip_address(canonical).packed


def build_challenge_transcript(
    *,
    device_id: str,
    challenge_id: str,
    nonce: bytes,
    kem_public_key: bytes,
    expires_at_unix: int,
) -> bytes:
    """Build C: the exact 6-field length-prefixed transcript signed by the service."""
    if len(nonce) != CHALLENGE_NONCE_SIZE:
        raise ValueError(f"nonce must be {CHALLENGE_NONCE_SIZE} bytes")
    if len(kem_public_key) != ML_KEM_768_PUBLIC_KEY_SIZE:
        raise ValueError(f"kem_public_key must be {ML_KEM_768_PUBLIC_KEY_SIZE} bytes")
    if expires_at_unix < 0:
        raise ValueError("expires_at_unix must be non-negative")

    return (
        length_prefix(PROTOCOL_LABEL)
        + length_prefix(device_id.encode("utf-8"))
        + length_prefix(challenge_id.encode("utf-8"))
        + length_prefix(nonce)
        + length_prefix(kem_public_key)
        + length_prefix(struct.pack(">Q", expires_at_unix))
    )


def build_response_transcript(
    *,
    challenge_transcript: bytes,
    kem_ciphertext: bytes,
    mac_address: str,
    ip_address: str,
) -> bytes:
    """Build R: C plus length-prefixed KEM ciphertext, raw MAC bytes, and packed IP bytes."""
    if len(kem_ciphertext) != ML_KEM_768_CIPHERTEXT_SIZE:
        raise ValueError(f"kem_ciphertext must be {ML_KEM_768_CIPHERTEXT_SIZE} bytes")

    return (
        challenge_transcript
        + length_prefix(kem_ciphertext)
        + length_prefix(mac_to_bytes(mac_address))
        + length_prefix(ip_to_bytes(ip_address))
    )


def _sha256(data: bytes) -> bytes:
    digest = hashes.Hash(hashes.SHA256())
    digest.update(data)
    return digest.finalize()


def derive_protocol_keys(
    shared_secret: bytes,
    response_transcript: bytes,
) -> tuple[bytes, bytes]:
    """Derive (K_confirm, K_session_delivery) via HKDF-SHA256 bound to SHA-256(R)."""
    if len(shared_secret) != ML_KEM_768_SHARED_SECRET_SIZE:
        raise ValueError(f"shared_secret must be {ML_KEM_768_SHARED_SECRET_SIZE} bytes")

    salt = _sha256(response_transcript)
    k_confirm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=INFO_CONFIRM,
    ).derive(shared_secret)
    k_session_delivery = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=INFO_SESSION_DELIVERY,
    ).derive(shared_secret)
    return k_confirm, k_session_delivery


def build_kem_wrap_aad(device_id: str, challenge_id: str) -> bytes:
    return (
        length_prefix(LABEL_KEM_WRAP)
        + length_prefix(device_id.encode("utf-8"))
        + length_prefix(challenge_id.encode("utf-8"))
    )


def wrap_kem_secret_key(
    kek: bytes,
    kem_secret_key: bytes,
    device_id: str,
    challenge_id: str,
) -> bytes:
    if len(kek) != KEK_SIZE:
        raise ValueError(f"KEK must be {KEK_SIZE} bytes")
    if len(kem_secret_key) != ML_KEM_768_SECRET_KEY_SIZE:
        raise ValueError(f"kem_secret_key must be {ML_KEM_768_SECRET_KEY_SIZE} bytes")
    iv = os.urandom(GCM_NONCE_SIZE)
    aad = build_kem_wrap_aad(device_id, challenge_id)
    ct = AESGCM(kek).encrypt(iv, kem_secret_key, aad)
    return iv + ct


def unwrap_kem_secret_key(
    kek: bytes,
    wrapped: bytes,
    device_id: str,
    challenge_id: str,
) -> bytearray:
    if len(kek) != KEK_SIZE:
        raise ValueError(f"KEK must be {KEK_SIZE} bytes")
    expected_len = GCM_NONCE_SIZE + ML_KEM_768_SECRET_KEY_SIZE + GCM_TAG_SIZE
    if len(wrapped) != expected_len:
        raise ValueError("Wrapped KEM secret key has invalid length")
    iv = wrapped[:GCM_NONCE_SIZE]
    ct = wrapped[GCM_NONCE_SIZE:]
    aad = build_kem_wrap_aad(device_id, challenge_id)
    return bytearray(AESGCM(kek).decrypt(iv, ct, aad))


def build_confirm_aad(device_id: str, challenge_id: str) -> bytes:
    return (
        length_prefix(LABEL_CONFIRM)
        + length_prefix(device_id.encode("utf-8"))
        + length_prefix(challenge_id.encode("utf-8"))
    )


def build_confirm_plaintext(device_id: str, challenge_id: str) -> bytes:
    return (
        length_prefix(LABEL_CLIENT_CONFIRM)
        + length_prefix(device_id.encode("utf-8"))
        + length_prefix(challenge_id.encode("utf-8"))
    )


def encrypt_key_confirmation(
    k_confirm: bytes,
    device_id: str,
    challenge_id: str,
) -> tuple[bytes, bytes]:
    nonce = os.urandom(GCM_NONCE_SIZE)
    aad = build_confirm_aad(device_id, challenge_id)
    plaintext = build_confirm_plaintext(device_id, challenge_id)
    ciphertext = AESGCM(k_confirm).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def verify_key_confirmation(
    k_confirm: bytes,
    confirmation_nonce: bytes,
    confirmation_ciphertext: bytes,
    device_id: str,
    challenge_id: str,
) -> bool:
    if len(confirmation_nonce) != GCM_NONCE_SIZE:
        return False
    expected = build_confirm_plaintext(device_id, challenge_id)
    if len(confirmation_ciphertext) != len(expected) + GCM_TAG_SIZE:
        return False
    aad = build_confirm_aad(device_id, challenge_id)
    try:
        decrypted = AESGCM(k_confirm).decrypt(
            confirmation_nonce,
            confirmation_ciphertext,
            aad,
        )
    except Exception:
        return False
    return hmac.compare_digest(decrypted, expected)


def build_session_aad(device_id: str, challenge_id: str) -> bytes:
    return (
        length_prefix(LABEL_SESSION)
        + length_prefix(device_id.encode("utf-8"))
        + length_prefix(challenge_id.encode("utf-8"))
    )


def encrypt_session_token(
    k_session_delivery: bytes,
    session_token: str,
    device_id: str,
    challenge_id: str,
) -> tuple[bytes, bytes]:
    nonce = os.urandom(GCM_NONCE_SIZE)
    aad = build_session_aad(device_id, challenge_id)
    ciphertext = AESGCM(k_session_delivery).encrypt(
        nonce,
        session_token.encode("utf-8"),
        aad,
    )
    return nonce, ciphertext


def decrypt_session_token(
    k_session_delivery: bytes,
    session_nonce: bytes,
    session_ciphertext: bytes,
    device_id: str,
    challenge_id: str,
) -> str:
    if len(session_nonce) != GCM_NONCE_SIZE:
        raise ValueError(f"session_nonce must be {GCM_NONCE_SIZE} bytes")
    aad = build_session_aad(device_id, challenge_id)
    plaintext = AESGCM(k_session_delivery).decrypt(
        session_nonce,
        session_ciphertext,
        aad,
    )
    return plaintext.decode("utf-8")
