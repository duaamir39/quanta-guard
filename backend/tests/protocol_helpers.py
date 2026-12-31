import base64
import uuid

from app.services.identity import get_service_identity
from app.services.key_exchange import encapsulate
from app.services.protocol import (
    build_challenge_transcript,
    build_response_transcript,
    decrypt_session_token,
    derive_protocol_keys,
    encrypt_key_confirmation,
)
from app.services.signature import sign_message, verify_signature


def random_mac() -> str:
    raw = uuid.uuid4().bytes[:6]
    return ":".join(f"{b:02x}" for b in raw)


def random_ipv4() -> str:
    raw = uuid.uuid4().bytes[:4]
    return f"10.{raw[0]}.{raw[1]}.{1 + (raw[2] % 254)}"


def build_verify_payload(
    challenge_json: dict,
    device_secret_key: bytes,
    mac_address: str,
    ip_address: str,
    pinned_service_pk: bytes | None = None,
    verify_service_sig: bool = True,
) -> tuple[dict, bytes, bytes]:
    """Simulate a device completing QuantaGuard-Auth-v1 against /challenge response."""
    service_pk = pinned_service_pk or get_service_identity().public_key

    device_id = challenge_json["device_id"]
    challenge_id = challenge_json["challenge_id"]
    nonce_bytes = base64.b64decode(challenge_json["nonce"], validate=True)
    kem_pk = base64.b64decode(challenge_json["kem_public_key"], validate=True)
    expires_at_unix = challenge_json["expires_at_unix"]
    service_sig = base64.b64decode(challenge_json["service_signature"], validate=True)

    challenge_transcript = build_challenge_transcript(
        device_id=device_id,
        challenge_id=challenge_id,
        nonce=nonce_bytes,
        kem_public_key=kem_pk,
        expires_at_unix=expires_at_unix,
    )

    if verify_service_sig:
        assert verify_signature(challenge_transcript, service_sig, service_pk) is True

    kem_ct, shared_secret = encapsulate(kem_pk)
    response_transcript = build_response_transcript(
        challenge_transcript=challenge_transcript,
        kem_ciphertext=kem_ct,
        mac_address=mac_address,
        ip_address=ip_address,
    )
    device_sig = sign_message(response_transcript, device_secret_key)
    k_confirm, k_session_delivery = derive_protocol_keys(
        shared_secret=shared_secret,
        response_transcript=response_transcript,
    )
    conf_nonce, conf_ct = encrypt_key_confirmation(
        k_confirm=k_confirm,
        device_id=device_id,
        challenge_id=challenge_id,
    )

    payload = {
        "device_id": device_id,
        "challenge_id": challenge_id,
        "mac_address": mac_address,
        "ip_address": ip_address,
        "kem_ciphertext": base64.b64encode(kem_ct).decode("ascii"),
        "device_signature": base64.b64encode(device_sig).decode("ascii"),
        "confirmation_nonce": base64.b64encode(conf_nonce).decode("ascii"),
        "confirmation_ciphertext": base64.b64encode(conf_ct).decode("ascii"),
    }
    return payload, k_confirm, k_session_delivery


def decrypt_verify_session(
    verify_json: dict,
    k_session_delivery: bytes,
    device_id: str,
    challenge_id: str,
) -> str:
    return decrypt_session_token(
        k_session_delivery=k_session_delivery,
        session_nonce=base64.b64decode(verify_json["session_nonce"], validate=True),
        session_ciphertext=base64.b64decode(verify_json["session_ciphertext"], validate=True),
        device_id=device_id,
        challenge_id=challenge_id,
    )
