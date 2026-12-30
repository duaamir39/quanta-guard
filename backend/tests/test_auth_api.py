import uuid

from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal
from app.models import AuthLog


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