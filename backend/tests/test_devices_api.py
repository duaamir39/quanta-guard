import base64
import uuid

from fastapi.testclient import TestClient

from app.core.database import SessionLocal, settings
from app.main import app
from app.models import AuthChallenge, AuthLog, AuthSession, Device
from app.services.signature import generate_keypair
from tests.protocol_helpers import build_verify_payload, random_ipv4, random_mac

client = TestClient(app)
ADMIN_HEADERS = {"X-Admin-Token": settings.admin_api_token}


def _create_device(role: str = "sensor", is_revoked: bool = False):
    public_key, secret_key = generate_keypair()
    device_id = f"dev-test-{uuid.uuid4().hex[:12]}"

    with SessionLocal() as db:
        device = Device(
            device_id=device_id,
            device_name="Device API Test",
            public_key=base64.b64encode(public_key).decode("ascii"),
            role=role,
            is_approved=True,
            is_revoked=is_revoked,
        )
        db.add(device)
        db.commit()

    return device_id, secret_key


def _cleanup(device_id: str) -> None:
    with SessionLocal() as db:
        db.query(AuthSession).filter(
            AuthSession.device_id == device_id
        ).delete(synchronize_session=False)
        db.query(AuthLog).filter(
            AuthLog.device_id == device_id
        ).delete(synchronize_session=False)
        db.query(AuthChallenge).filter(
            AuthChallenge.device_id == device_id
        ).delete(synchronize_session=False)
        db.query(Device).filter(
            Device.device_id == device_id
        ).delete(synchronize_session=False)
        db.commit()


def test_device_response_includes_role_on_list_and_revoke():
    device_id, _ = _create_device(role="camera")

    try:
        list_resp = client.get("/api/v1/devices/", headers=ADMIN_HEADERS)
        assert list_resp.status_code == 200
        match = next(d for d in list_resp.json() if d["device_id"] == device_id)
        assert match["role"] == "camera"

        revoke_resp = client.post(
            f"/api/v1/devices/{device_id}/revoke",
            headers=ADMIN_HEADERS,
        )
        assert revoke_resp.status_code == 200
        assert revoke_resp.json()["role"] == "camera"
        assert revoke_resp.json()["is_revoked"] is True
    finally:
        _cleanup(device_id)


def test_update_device_role_requires_admin_and_validates():
    device_id, _ = _create_device(role="initial-role")

    try:
        # Requires admin token
        assert (
            client.patch(
                f"/api/v1/devices/{device_id}/role",
                json={"role": "new-role"},
            ).status_code
            == 401
        )

        # Unknown device -> 404
        assert (
            client.patch(
                f"/api/v1/devices/missing-{uuid.uuid4().hex}/role",
                headers=ADMIN_HEADERS,
                json={"role": "new-role"},
            ).status_code
            == 404
        )

        # Blank and oversized roles -> 422
        assert (
            client.patch(
                f"/api/v1/devices/{device_id}/role",
                headers=ADMIN_HEADERS,
                json={"role": "   "},
            ).status_code
            == 422
        )
        assert (
            client.patch(
                f"/api/v1/devices/{device_id}/role",
                headers=ADMIN_HEADERS,
                json={"role": "r" * 51},
            ).status_code
            == 422
        )

        # Succeeds without requiring an existing AccessPolicy
        resp = client.patch(
            f"/api/v1/devices/{device_id}/role",
            headers=ADMIN_HEADERS,
            json={"role": "updated-role"},
        )
        assert resp.status_code == 200
        assert resp.json()["role"] == "updated-role"
    finally:
        _cleanup(device_id)


def test_re_enroll_requires_admin_and_revoked_state_and_valid_key():
    device_id, _ = _create_device(role="sensor", is_revoked=False)
    new_pk, _ = generate_keypair()
    new_pk_b64 = base64.b64encode(new_pk).decode("ascii")

    try:
        # Requires admin token
        assert (
            client.post(
                f"/api/v1/devices/{device_id}/re-enroll",
                json={"public_key": new_pk_b64},
            ).status_code
            == 401
        )

        # Unknown device -> 404
        assert (
            client.post(
                f"/api/v1/devices/missing-{uuid.uuid4().hex}/re-enroll",
                headers=ADMIN_HEADERS,
                json={"public_key": new_pk_b64},
            ).status_code
            == 404
        )

        # Active (non-revoked) device -> 409
        assert (
            client.post(
                f"/api/v1/devices/{device_id}/re-enroll",
                headers=ADMIN_HEADERS,
                json={"public_key": new_pk_b64},
            ).status_code
            == 409
        )

        # Invalid public key -> 422
        assert (
            client.post(
                f"/api/v1/devices/{device_id}/re-enroll",
                headers=ADMIN_HEADERS,
                json={"public_key": base64.b64encode(b"short").decode("ascii")},
            ).status_code
            == 422
        )
    finally:
        _cleanup(device_id)


def test_re_enroll_revoked_device_rotates_key_and_invalidates_challenges_and_sessions():
    device_id, old_secret = _create_device(role="sensor", is_revoked=False)
    new_pk, new_secret = generate_keypair()
    new_pk_b64 = base64.b64encode(new_pk).decode("ascii")
    mac = random_mac()
    ip = random_ipv4()

    try:
        # Authenticate once so an active session exists before revocation.
        ch_sess = client.post(f"/api/v1/auth/challenge/{device_id}")
        assert ch_sess.status_code == 200
        sess_payload, _, _ = build_verify_payload(ch_sess.json(), old_secret, mac, ip)
        assert client.post("/api/v1/auth/verify", json=sess_payload).status_code == 200

        # Issue an unused challenge before revocation.
        pre_challenge = client.post(f"/api/v1/auth/challenge/{device_id}")
        assert pre_challenge.status_code == 200
        old_ch_json = pre_challenge.json()
        old_challenge_id = old_ch_json["challenge_id"]
        old_payload, _, _ = build_verify_payload(old_ch_json, old_secret, mac, ip)

        # Revoke the device (must revoke active session & scrub unused challenge).
        revoke_resp = client.post(
            f"/api/v1/devices/{device_id}/revoke",
            headers=ADMIN_HEADERS,
        )
        assert revoke_resp.status_code == 200
        assert revoke_resp.json()["is_revoked"] is True

        # Active session is revoked so authorization returns 401.
        assert (
            client.post(
                "/api/v1/authorization/check",
                headers=ADMIN_HEADERS,
                json={
                    "mac_address": mac,
                    "ip_address": ip,
                    "network": "192.168.1.0/24",
                    "port": 80,
                },
            ).status_code
            == 401
        )

        # Admin re-enrolls the revoked device with a new key and role.
        re_enroll_resp = client.post(
            f"/api/v1/devices/{device_id}/re-enroll",
            headers=ADMIN_HEADERS,
            json={"public_key": new_pk_b64, "role": "gateway"},
        )
        assert re_enroll_resp.status_code == 200
        body = re_enroll_resp.json()
        assert body["is_revoked"] is False
        assert body["is_approved"] is True
        assert body["role"] == "gateway"

        # Pre-revocation challenge must be invalidated and secret scrubbed.
        with SessionLocal() as db:
            old_ch = (
                db.query(AuthChallenge)
                .filter_by(device_id=device_id, challenge_id=old_challenge_id)
                .first()
            )
            assert old_ch is not None
            assert old_ch.used_at is not None
            assert old_ch.kem_secret_key_enc is None

        assert client.post("/api/v1/auth/verify", json=old_payload).status_code == 401

        # Fresh challenge: old key fails (401), new key succeeds (200).
        ch_old = client.post(f"/api/v1/auth/challenge/{device_id}")
        assert ch_old.status_code == 200
        payload_old, _, _ = build_verify_payload(ch_old.json(), old_secret, mac, ip)
        assert client.post("/api/v1/auth/verify", json=payload_old).status_code == 401

        ch_new = client.post(f"/api/v1/auth/challenge/{device_id}")
        assert ch_new.status_code == 200
        payload_new, _, _ = build_verify_payload(ch_new.json(), new_secret, mac, ip)
        verify_new = client.post("/api/v1/auth/verify", json=payload_new)
        assert verify_new.status_code == 200
        assert verify_new.json()["authenticated"] is True
    finally:
        _cleanup(device_id)
