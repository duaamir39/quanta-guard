import base64
import uuid

from fastapi.testclient import TestClient

from app.core.database import SessionLocal, settings
from app.main import app
from app.models import AccessPolicy, AuthChallenge, AuthLog, AuthSession, Device
from app.services.signature import generate_keypair
from tests.protocol_helpers import build_verify_payload, random_ipv4, random_mac

client = TestClient(app)


def create_test_records(authenticate: bool = True):
    public_key, secret_key = generate_keypair()
    suffix = uuid.uuid4().hex[:10]
    device_id = f"api-test-{suffix}"
    role = f"api-role-{suffix}"
    mac = random_mac()
    ip = random_ipv4()

    with SessionLocal() as db:
        device = Device(
            device_id=device_id,
            device_name="Authorization API Test",
            public_key=base64.b64encode(public_key).decode("ascii"),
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

    if authenticate:
        ch_resp = client.post(f"/api/v1/auth/challenge/{device_id}")
        assert ch_resp.status_code == 200
        payload, _, _ = build_verify_payload(ch_resp.json(), secret_key, mac, ip)
        v_resp = client.post("/api/v1/auth/verify", json=payload)
        assert v_resp.status_code == 200

    return device_id, role, mac, ip


def cleanup_test_records(device_id, role):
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
        db.query(AccessPolicy).filter(
            AccessPolicy.role == role
        ).delete(synchronize_session=False)
        db.commit()


def test_authorization_allowed():
    device_id, role, mac, ip = create_test_records()

    try:
        response = client.post(
            "/api/v1/authorization/check",
            headers={"X-Admin-Token": settings.admin_api_token},
            json={
                "mac_address": mac,
                "ip_address": ip,
                "network": "192.168.1.0/24",
                "port": 80,
            },
        )

        assert response.status_code == 200
        assert response.json()["authorized"] is True
        assert response.json()["reason"] == "Access granted"
        assert response.json()["role"] == role
        assert response.json()["device_id"] == device_id
    finally:
        cleanup_test_records(device_id, role)


def test_authorization_wrong_port_denied():
    device_id, role, mac, ip = create_test_records()

    try:
        response = client.post(
            "/api/v1/authorization/check",
            headers={"X-Admin-Token": settings.admin_api_token},
            json={
                "mac_address": mac,
                "ip_address": ip,
                "network": "192.168.1.0/24",
                "port": 443,
            },
        )

        assert response.status_code == 200
        assert response.json()["authorized"] is False
        assert response.json()["reason"] == "Port not allowed"
        assert response.json()["device_id"] == device_id
    finally:
        cleanup_test_records(device_id, role)


def test_authorization_requires_admin_token():
    response = client.post(
        "/api/v1/authorization/check",
        json={
            "mac_address": random_mac(),
            "ip_address": random_ipv4(),
            "network": "192.168.1.0/24",
            "port": 80,
        },
    )

    assert response.status_code == 401


def test_authorization_requires_active_matching_session():
    device_id, role, mac, ip = create_test_records(authenticate=False)

    try:
        response = client.post(
            "/api/v1/authorization/check",
            headers={"X-Admin-Token": settings.admin_api_token},
            json={
                "mac_address": mac,
                "ip_address": ip,
                "network": "192.168.1.0/24",
                "port": 80,
            },
        )
        assert response.status_code == 401
    finally:
        cleanup_test_records(device_id, role)
