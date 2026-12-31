import base64
from datetime import datetime, timedelta, timezone
import uuid

from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal
from app.models import AuthChallenge, AuthLog, Device
from app.services.signature import generate_keypair, sign_message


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

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/auth/verify",
            json={
                "device_id": device_id,
                "nonce": "invalid-nonce",
                "signature": "invalid-signature",
            },
        )

    assert response.status_code == 403

    with SessionLocal() as db:
        log = (
            db.query(AuthLog)
            .filter(
                AuthLog.reason == f"Unknown device: {device_id}"
            )
            .first()
        )

        assert log is not None
        assert log.status == "failed"
        assert log.event_type == "authentication"

        db.delete(log)
        db.commit()


def test_challenge_verify_success():
    device_id, secret_key = create_approved_device()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            nonce = challenge_resp.json()["nonce"]

            signature = base64.b64encode(
                sign_message(nonce.encode("utf-8"), secret_key)
            ).decode("ascii")

            verify_resp = client.post(
                "/api/v1/auth/verify",
                json={
                    "device_id": device_id,
                    "nonce": nonce,
                    "signature": signature,
                },
            )

        assert verify_resp.status_code == 200
        body = verify_resp.json()
        assert body["authenticated"] is True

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
    finally:
        cleanup_device(device_id)


def test_challenge_replay_rejected():
    device_id, secret_key = create_approved_device()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            nonce = challenge_resp.json()["nonce"]

            signature = base64.b64encode(
                sign_message(nonce.encode("utf-8"), secret_key)
            ).decode("ascii")

            payload = {
                "device_id": device_id,
                "nonce": nonce,
                "signature": signature,
            }

            first_resp = client.post("/api/v1/auth/verify", json=payload)
            assert first_resp.status_code == 200

            replay_resp = client.post("/api/v1/auth/verify", json=payload)
            assert replay_resp.status_code == 401
    finally:
        cleanup_device(device_id)


def test_expired_challenge_rejected():
    device_id, secret_key = create_approved_device()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            nonce = challenge_resp.json()["nonce"]

            with SessionLocal() as db:
                challenge = (
                    db.query(AuthChallenge)
                    .filter(
                        AuthChallenge.device_id == device_id,
                        AuthChallenge.nonce == nonce,
                    )
                    .first()
                )
                assert challenge is not None
                challenge.expires_at = datetime.now(timezone.utc) - timedelta(seconds=10)
                db.commit()

            signature = base64.b64encode(
                sign_message(nonce.encode("utf-8"), secret_key)
            ).decode("ascii")

            verify_resp = client.post(
                "/api/v1/auth/verify",
                json={
                    "device_id": device_id,
                    "nonce": nonce,
                    "signature": signature,
                },
            )
            assert verify_resp.status_code == 401
    finally:
        cleanup_device(device_id)


def test_revoked_device_challenge_and_verify_rejected():
    device_id, secret_key = create_approved_device()

    try:
        with TestClient(app) as client:
            challenge_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
            assert challenge_resp.status_code == 200
            nonce = challenge_resp.json()["nonce"]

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

            signature = base64.b64encode(
                sign_message(nonce.encode("utf-8"), secret_key)
            ).decode("ascii")

            verify_resp = client.post(
                "/api/v1/auth/verify",
                json={
                    "device_id": device_id,
                    "nonce": nonce,
                    "signature": signature,
                },
            )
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
            nonce = challenge_resp.json()["nonce"]

            wrong_signature = base64.b64encode(
                sign_message(nonce.encode("utf-8"), other_secret_key)
            ).decode("ascii")

            verify_resp = client.post(
                "/api/v1/auth/verify",
                json={
                    "device_id": device_id,
                    "nonce": nonce,
                    "signature": wrong_signature,
                },
            )
            assert verify_resp.status_code == 401
    finally:
        cleanup_device(device_id)