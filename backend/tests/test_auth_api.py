import base64
from datetime import datetime, timedelta, timezone
import hashlib
import uuid

from fastapi.testclient import TestClient

from app.core.database import SessionLocal
from app.main import app
from app.models import AuthChallenge, AuthLog, AuthSession, Device
from app.services.signature import generate_keypair
from tests.protocol_helpers import (
    build_verify_payload,
    decrypt_verify_session,
    random_ipv4,
    random_mac,
)


def create_approved_device():
    public_key, secret_key = generate_keypair()
    device_id = f"auth-test-{uuid.uuid4().hex[:12]}"

    with SessionLocal() as db:
        device = Device(
            device_id=device_id,
            device_name="Auth API Test Device",
            public_key=base64.b64encode(public_key).decode("ascii"),
            is_approved=True,
            is_revoked=False,
        )
        db.add(device)
        db.commit()

    return device_id, secret_key


def cleanup_device(device_id: str):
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


def test_unknown_device_attempt_is_logged():
    device_id = f"unknown-{uuid.uuid4().hex}"
    _, secret_key = generate_keypair()

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/auth/verify",
            json={
                "device_id": device_id,
                "challenge_id": str(uuid.uuid4()),
                "mac_address": random_mac(),
                "ip_address": random_ipv4(),
                "kem_ciphertext": base64.b64encode(b"\x01" * 1088).decode("ascii"),
                "device_signature": base64.b64encode(b"\x02" * 3309).decode("ascii"),
                "confirmation_nonce": base64.b64encode(b"\x03" * 12).decode("ascii"),
                "confirmation_ciphertext": base64.b64encode(b"\x04" * 64).decode("ascii"),
            },
        )

    assert response.status_code == 403

    with SessionLocal() as db:
        log = (
            db.query(AuthLog)
            .filter(AuthLog.reason == f"Unknown device: {device_id}")
            .first()
        )

        assert log is not None
        assert log.status == "failed"
        assert log.event_type == "authentication"

        db.delete(log)
        db.commit()


def test_challenge_verify_success():
    device_id, secret_key = create_approved_device()
    mac = random_mac()
    ip = random_ipv4()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            challenge_json = challenge_resp.json()
            challenge_id = challenge_json["challenge_id"]

            payload, _, k_session = build_verify_payload(
                challenge_json,
                secret_key,
                mac,
                ip,
            )

            verify_resp = client.post("/api/v1/auth/verify", json=payload)

        assert verify_resp.status_code == 200
        body = verify_resp.json()
        assert body["authenticated"] is True
        assert "session_token" not in body
        session_token = decrypt_verify_session(body, k_session, device_id, challenge_id)
        expected_hash = hashlib.sha256(session_token.encode("utf-8")).hexdigest()

        with SessionLocal() as db:
            log = (
                db.query(AuthLog)
                .filter(
                    AuthLog.device_id == device_id,
                    AuthLog.status == "success",
                )
                .first()
            )
            assert log is not None
            assert log.event_type == "authentication"

            session = db.query(AuthSession).filter_by(device_id=device_id).first()
            assert session is not None
            assert session.token_hash == expected_hash
            assert session.mac_address == mac
            assert session.ip_address == ip
            assert session.challenge_id == challenge_id

            challenge = db.query(AuthChallenge).filter_by(challenge_id=challenge_id).first()
            assert challenge is not None
            assert challenge.used_at is not None
            assert challenge.kem_secret_key_enc is None
    finally:
        cleanup_device(device_id)


def test_challenge_replay_rejected():
    device_id, secret_key = create_approved_device()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            payload, _, _ = build_verify_payload(
                challenge_resp.json(),
                secret_key,
                random_mac(),
                random_ipv4(),
            )

            first_resp = client.post("/api/v1/auth/verify", json=payload)
            assert first_resp.status_code == 200

            replay_resp = client.post("/api/v1/auth/verify", json=payload)
            assert replay_resp.status_code == 401

        with SessionLocal() as db:
            assert db.query(AuthSession).filter_by(device_id=device_id).count() == 1
    finally:
        cleanup_device(device_id)


def test_expired_challenge_rejected():
    device_id, secret_key = create_approved_device()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            challenge_json = challenge_resp.json()
            challenge_id = challenge_json["challenge_id"]

            payload, _, _ = build_verify_payload(
                challenge_json,
                secret_key,
                random_mac(),
                random_ipv4(),
            )

            with SessionLocal() as db:
                challenge = (
                    db.query(AuthChallenge)
                    .filter(
                        AuthChallenge.device_id == device_id,
                        AuthChallenge.challenge_id == challenge_id,
                    )
                    .first()
                )
                assert challenge is not None
                challenge.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
                db.commit()

            verify_resp = client.post("/api/v1/auth/verify", json=payload)
            assert verify_resp.status_code == 401

        with SessionLocal() as db:
            challenge = (
                db.query(AuthChallenge)
                .filter_by(challenge_id=challenge_id)
                .first()
            )
            assert challenge is not None
            assert challenge.kem_secret_key_enc is None
    finally:
        cleanup_device(device_id)


def test_revoked_device_challenge_and_verify_rejected():
    device_id, secret_key = create_approved_device()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            payload, _, _ = build_verify_payload(
                challenge_resp.json(),
                secret_key,
                random_mac(),
                random_ipv4(),
            )

            with SessionLocal() as db:
                device = (
                    db.query(Device)
                    .filter(Device.device_id == device_id)
                    .first()
                )
                assert device is not None
                device.is_revoked = True
                db.commit()

            new_challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert new_challenge_resp.status_code == 403

            verify_resp = client.post("/api/v1/auth/verify", json=payload)
            assert verify_resp.status_code == 403
    finally:
        cleanup_device(device_id)


def test_invalid_signature_returns_401():
    device_id, _ = create_approved_device()
    _, other_secret_key = generate_keypair()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            payload, _, _ = build_verify_payload(
                challenge_resp.json(),
                other_secret_key,
                random_mac(),
                random_ipv4(),
            )

            verify_resp = client.post("/api/v1/auth/verify", json=payload)
            assert verify_resp.status_code == 401
    finally:
        cleanup_device(device_id)
