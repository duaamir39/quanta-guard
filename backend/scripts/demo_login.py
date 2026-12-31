"""End-to-end simulated device login against a running Quanta Guard server.

Usage (from ~/quanta-guard/backend with the API running on http://127.0.0.1:8000):
    ~/qg-env/bin/python scripts/demo_login.py

Never prints admin tokens, enrollment codes, session tokens, keys, or .env values.
"""

import argparse
import base64
import json
from pathlib import Path
import secrets
import sys
import urllib.error
import urllib.request
import uuid

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.core.database import settings  # noqa: E402
from app.services.key_exchange import encapsulate  # noqa: E402
from app.services.protocol import (  # noqa: E402
    ML_DSA_65_PUBLIC_KEY_SIZE,
    build_challenge_transcript,
    build_response_transcript,
    decrypt_session_token,
    derive_protocol_keys,
    encrypt_key_confirmation,
)
from app.services.signature import generate_keypair, sign_message, verify_signature  # noqa: E402


def _request_json(
    base_url: str,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict | list | None]:
    url = f"{base_url.rstrip('/')}{path}"
    req_headers = {"Accept": "application/json"}
    if headers:
        req_headers.update(headers)

    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        req_headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8")
        try:
            parsed = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            parsed = None
        return err.code, parsed


def _random_mac() -> str:
    raw = bytearray(secrets.token_bytes(6))
    # Set locally administered bit (0x02) and clear multicast bit (0x01).
    raw[0] = (raw[0] | 0x02) & 0xFE
    return ":".join(f"{b:02x}" for b in raw)


def _random_ip() -> str:
    raw = secrets.token_bytes(2)
    return f"10.{raw[0]}.{raw[1]}.{1 + (secrets.randbelow(253))}"


def _report(step: str, ok: bool, detail: str = "") -> bool:
    label = "PASS" if ok else "FAIL"
    suffix = f" ({detail})" if detail else ""
    print(f"[{label}] {step}{suffix}")
    return ok


def _load_pinned_service_public_key() -> bytes:
    pub_path_str = settings.service_identity_public_key_path
    if not pub_path_str:
        raise RuntimeError("SERVICE_IDENTITY_PUBLIC_KEY_PATH is not configured in settings.")
    pub_path = Path(pub_path_str)
    if not pub_path.is_file():
        raise RuntimeError("Pinned service identity public key file does not exist.")
    data = pub_path.read_bytes()
    if len(data) != ML_DSA_65_PUBLIC_KEY_SIZE:
        raise RuntimeError(
            f"Pinned service public key must be exactly {ML_DSA_65_PUBLIC_KEY_SIZE} bytes."
        )
    return data


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Simulate a Quanta Guard device login against the running HTTP API."
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="Base URL of the running Quanta Guard API (default: http://127.0.0.1:8000).",
    )
    args = parser.parse_args()
    base_url = args.base_url

    admin_headers = {"X-Admin-Token": settings.admin_api_token}

    suffix = uuid.uuid4().hex[:10]
    device_id = f"demo-device-{suffix}"
    role = f"demo-role-{suffix}"
    mac_address = _random_mac()
    wrong_mac = _random_mac()
    while wrong_mac == mac_address:
        wrong_mac = _random_mac()
    ip_address = _random_ip()
    allowed_network = "192.168.100.0/24"
    allowed_port = 443
    blocked_port = 22

    # Fresh ML-DSA-65 device keypair kept only in memory.
    device_pk, device_sk = generate_keypair()
    device_pk_b64 = base64.b64encode(device_pk).decode("ascii")

    all_ok = True

    try:
        pinned_service_pk = _load_pinned_service_public_key()
        all_ok &= _report("Load pinned service public key", True)
    except Exception as exc:
        _report("Load pinned service public key", False, str(exc))
        return 1

    # 1. Pre-register device
    status, data = _request_json(
        base_url,
        "POST",
        "/api/v1/enrollment/pre-register",
        body={"device_id": device_id},
        headers=admin_headers,
    )
    ok = status == 201 and isinstance(data, dict) and bool(data.get("enrollment_code"))
    all_ok &= _report("Pre-register device", ok, f"status={status}")
    if not ok:
        return 1
    enrollment_code = data["enrollment_code"]

    # 2. Enroll device
    status, data = _request_json(
        base_url,
        "POST",
        "/api/v1/enrollment/",
        body={
            "device_id": device_id,
            "device_name": f"Demo Device {suffix}",
            "public_key": device_pk_b64,
            "enrollment_code": enrollment_code,
        },
    )
    ok = status == 201 and isinstance(data, dict) and "id" in data
    all_ok &= _report("Enroll device", ok, f"status={status}")
    if not ok:
        return 1
    enrollment_id = data["id"]

    # 3. Approve enrollment with role
    status, data = _request_json(
        base_url,
        "POST",
        f"/api/v1/enrollment/{enrollment_id}/approve",
        body={"role": role},
        headers=admin_headers,
    )
    ok = (
        status == 200
        and isinstance(data, dict)
        and data.get("role") == role
        and data.get("is_approved") is True
    )
    all_ok &= _report("Approve enrollment with role", ok, f"status={status}")
    if not ok:
        return 1

    # 4. Create policy for role
    status, data = _request_json(
        base_url,
        "POST",
        "/api/v1/policies/",
        body={
            "role": role,
            "description": "Temporary demo login policy",
            "allowed_networks": [allowed_network],
            "allowed_ports": [allowed_port],
            "is_active": True,
        },
        headers=admin_headers,
    )
    ok = status == 201 and isinstance(data, dict) and data.get("role") == role
    all_ok &= _report("Create role policy", ok, f"status={status}")
    if not ok:
        return 1

    # 5. Request challenge
    status, ch = _request_json(
        base_url,
        "POST",
        f"/api/v1/auth/challenge/{device_id}",
    )
    ok = status == 200 and isinstance(ch, dict) and "challenge_id" in ch
    all_ok &= _report("Request authentication challenge", ok, f"status={status}")
    if not ok:
        return 1

    # 6. Verify service signature using pinned public key file
    challenge_id = ch["challenge_id"]
    nonce_bytes = base64.b64decode(ch["nonce"], validate=True)
    kem_pk = base64.b64decode(ch["kem_public_key"], validate=True)
    expires_at_unix = ch["expires_at_unix"]
    service_sig = base64.b64decode(ch["service_signature"], validate=True)

    challenge_transcript = build_challenge_transcript(
        device_id=device_id,
        challenge_id=challenge_id,
        nonce=nonce_bytes,
        kem_public_key=kem_pk,
        expires_at_unix=expires_at_unix,
    )
    svc_sig_ok = verify_signature(challenge_transcript, service_sig, pinned_service_pk)
    all_ok &= _report("Verify service signature with pinned key", svc_sig_ok)
    if not svc_sig_ok:
        return 1

    # 7. Encapsulate, sign R, derive keys, send verify
    kem_ct, shared_secret = encapsulate(kem_pk)
    response_transcript = build_response_transcript(
        challenge_transcript=challenge_transcript,
        kem_ciphertext=kem_ct,
        mac_address=mac_address,
        ip_address=ip_address,
    )
    device_sig = sign_message(response_transcript, device_sk)
    k_confirm, k_session_delivery = derive_protocol_keys(
        shared_secret=shared_secret,
        response_transcript=response_transcript,
    )
    conf_nonce, conf_ct = encrypt_key_confirmation(
        k_confirm=k_confirm,
        device_id=device_id,
        challenge_id=challenge_id,
    )

    verify_payload = {
        "device_id": device_id,
        "challenge_id": challenge_id,
        "mac_address": mac_address,
        "ip_address": ip_address,
        "kem_ciphertext": base64.b64encode(kem_ct).decode("ascii"),
        "device_signature": base64.b64encode(device_sig).decode("ascii"),
        "confirmation_nonce": base64.b64encode(conf_nonce).decode("ascii"),
        "confirmation_ciphertext": base64.b64encode(conf_ct).decode("ascii"),
    }

    status, verify_data = _request_json(
        base_url,
        "POST",
        "/api/v1/auth/verify",
        body=verify_payload,
    )
    ok = (
        status == 200
        and isinstance(verify_data, dict)
        and verify_data.get("authenticated") is True
        and "session_token" not in verify_data
    )
    all_ok &= _report("Verify device authentication", ok, f"status={status}")
    if not ok:
        return 1

    # 8. Decrypt session token locally (never printed)
    try:
        session_token = decrypt_session_token(
            k_session_delivery=k_session_delivery,
            session_nonce=base64.b64decode(verify_data["session_nonce"], validate=True),
            session_ciphertext=base64.b64decode(verify_data["session_ciphertext"], validate=True),
            device_id=device_id,
            challenge_id=challenge_id,
        )
        decrypt_ok = bool(session_token)
        del session_token
    except Exception:
        decrypt_ok = False
    all_ok &= _report("Decrypt session token", decrypt_ok)

    # 9. Authorization check: allowed port (expect authorized=True)
    status, data = _request_json(
        base_url,
        "POST",
        "/api/v1/authorization/check",
        body={
            "mac_address": mac_address,
            "ip_address": ip_address,
            "network": allowed_network,
            "port": allowed_port,
        },
        headers=admin_headers,
    )
    ok = (
        status == 200
        and isinstance(data, dict)
        and data.get("authorized") is True
        and data.get("device_id") == device_id
    )
    all_ok &= _report(
        f"Authorize allowed port {allowed_port}",
        ok,
        f"status={status}",
    )

    # 10. Authorization check: blocked port (expect authorized=False)
    status, data = _request_json(
        base_url,
        "POST",
        "/api/v1/authorization/check",
        body={
            "mac_address": mac_address,
            "ip_address": ip_address,
            "network": allowed_network,
            "port": blocked_port,
        },
        headers=admin_headers,
    )
    ok = (
        status == 200
        and isinstance(data, dict)
        and data.get("authorized") is False
    )
    all_ok &= _report(
        f"Authorize blocked port {blocked_port} denied",
        ok,
        f"status={status}",
    )

    # 11. Authorization check: wrong MAC (expect 401)
    status, _ = _request_json(
        base_url,
        "POST",
        "/api/v1/authorization/check",
        body={
            "mac_address": wrong_mac,
            "ip_address": ip_address,
            "network": allowed_network,
            "port": allowed_port,
        },
        headers=admin_headers,
    )
    all_ok &= _report(
        "Authorize wrong MAC rejected",
        status == 401,
        f"status={status}",
    )

    # 12. Replay verify request (expect 401)
    status, _ = _request_json(
        base_url,
        "POST",
        "/api/v1/auth/verify",
        body=verify_payload,
    )
    all_ok &= _report(
        "Replay verify rejected",
        status == 401,
        f"status={status}",
    )

    # 13. Revoke device
    status, data = _request_json(
        base_url,
        "POST",
        f"/api/v1/devices/{device_id}/revoke",
        headers=admin_headers,
    )
    ok = status == 200 and isinstance(data, dict) and data.get("is_revoked") is True
    all_ok &= _report("Revoke device", ok, f"status={status}")

    # 14. Confirm authorization now fails (expect 401)
    status, _ = _request_json(
        base_url,
        "POST",
        "/api/v1/authorization/check",
        body={
            "mac_address": mac_address,
            "ip_address": ip_address,
            "network": allowed_network,
            "port": allowed_port,
        },
        headers=admin_headers,
    )
    all_ok &= _report(
        "Authorize after revoke rejected",
        status == 401,
        f"status={status}",
    )

    print(f"Summary: {'ALL PASSED' if all_ok else 'ONE OR MORE FAILED'} (device_id={device_id})")
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
