import uuid

from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal, settings
from app.models import Device, AccessPolicy, AuthLog

client = TestClient(app)


def create_test_records():
    db = SessionLocal()
    suffix = uuid.uuid4().hex[:10]
    device_id = f"api-test-{suffix}"
    role = f"api-role-{suffix}"

    device = Device(
        device_id=device_id,
        device_name="Authorization API Test",
        public_key="test-public-key",
        role=role,
        is_approved=True,
        is_revoked=False,
    )

    policy = AccessPolicy(
        role=role,
        description="Automated API test policy",
        allowed_networks=["192.168.1.0/24"],
        allowed_ports=[80],
        is_active=True,
    )

    db.add_all([device, policy])
    db.commit()
    db.close()

    return device_id, role


def cleanup_test_records(device_id, role):
    db = SessionLocal()
    db.query(AuthLog).filter(
        AuthLog.device_id == device_id
    ).delete(synchronize_session=False)

    db.query(Device).filter(
        Device.device_id == device_id
    ).delete(synchronize_session=False)

    db.query(AccessPolicy).filter(
        AccessPolicy.role == role
    ).delete(synchronize_session=False)

    db.commit()
    db.close()


def test_authorization_allowed():
    device_id, role = create_test_records()

    try:
        response = client.post(
            "/api/v1/authorization/check",
            headers={"X-Admin-Token": settings.admin_api_token},
            json={
                "device_id": device_id,
                "network": "192.168.1.0/24",
                "port": 80,
            },
        )

        assert response.status_code == 200
        assert response.json()["authorized"] is True
        assert response.json()["reason"] == "Access granted"
        assert response.json()["role"] == role
    finally:
        cleanup_test_records(device_id, role)


def test_authorization_wrong_port_denied():
    device_id, role = create_test_records()

    try:
        response = client.post(
            "/api/v1/authorization/check",
            headers={"X-Admin-Token": settings.admin_api_token},
            json={
                "device_id": device_id,
                "network": "192.168.1.0/24",
                "port": 443,
            },
        )

        assert response.status_code == 200
        assert response.json()["authorized"] is False
        assert response.json()["reason"] == "Port not allowed"
    finally:
        cleanup_test_records(device_id, role)


def test_authorization_requires_admin_token():
    response = client.post(
        "/api/v1/authorization/check",
        json={
            "device_id": "unknown-device",
            "network": "192.168.1.0/24",
            "port": 80,
        },
    )

    assert response.status_code == 401
