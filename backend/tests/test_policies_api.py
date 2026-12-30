
import uuid

from fastapi.testclient import TestClient

from app.main import app
from app.core.database import SessionLocal, settings
from app.models import AccessPolicy

client = TestClient(app)

ADMIN_HEADERS = {"X-Admin-Token": settings.admin_api_token}


def unique_role():
    return f"test-policy-{uuid.uuid4().hex[:10]}"


def cleanup_policy(role):
    db = SessionLocal()
    db.query(AccessPolicy).filter(
        AccessPolicy.role == role
    ).delete(synchronize_session=False)
    db.commit()
    db.close()


def test_create_policy():
    role = unique_role()

    try:
        response = client.post(
            "/api/v1/policies/",
            headers=ADMIN_HEADERS,
            json={
                "role": role,
                "description": "Automated test policy",
                "allowed_networks": ["192.168.1.0/24"],
                "allowed_ports": [80, 443],
                "is_active": True,
            },
        )

        assert response.status_code == 201
        assert response.json()["role"] == role
        assert response.json()["is_active"] is True
    finally:
        cleanup_policy(role)


def test_list_policies():
    role = unique_role()
    db = SessionLocal()
    db.add(AccessPolicy(
        role=role,
        allowed_networks=["10.0.0.0/24"],
        allowed_ports=[80],
        is_active=True,
    ))
    db.commit()
    db.close()

    try:
        response = client.get(
            "/api/v1/policies/",
            headers=ADMIN_HEADERS,
        )

        assert response.status_code == 200
        assert any(p["role"] == role for p in response.json())
    finally:
        cleanup_policy(role)


def test_update_policy():
    role = unique_role()
    db = SessionLocal()
    policy = AccessPolicy(
        role=role,
        allowed_networks=["192.168.1.0/24"],
        allowed_ports=[80],
        is_active=True,
    )
    db.add(policy)
    db.commit()
    policy_id = policy.id
    db.close()

    try:
        response = client.put(
            f"/api/v1/policies/{policy_id}",
            headers=ADMIN_HEADERS,
            json={
                "description": "Updated policy",
                "allowed_ports": [80, 443],
            },
        )

        assert response.status_code == 200
        assert response.json()["description"] == "Updated policy"
        assert response.json()["allowed_ports"] == [80, 443]
    finally:
        cleanup_policy(role)


def test_update_policy_status():
    role = unique_role()
    db = SessionLocal()
    policy = AccessPolicy(
        role=role,
        allowed_networks=["10.0.0.0/24"],
        allowed_ports=[80],
        is_active=True,
    )
    db.add(policy)
    db.commit()
    policy_id = policy.id
    db.close()

    try:
        response = client.patch(
            f"/api/v1/policies/{policy_id}/status",
            headers=ADMIN_HEADERS,
            json={"is_active": False},
        )

        assert response.status_code == 200
        assert response.json()["is_active"] is False
    finally:
        cleanup_policy(role)


def test_duplicate_policy_role_rejected():
    role = unique_role()
    db = SessionLocal()
    db.add(AccessPolicy(
        role=role,
        allowed_networks=[],
        allowed_ports=[],
        is_active=True,
    ))
    db.commit()
    db.close()

    try:
        response = client.post(
            "/api/v1/policies/",
            headers=ADMIN_HEADERS,
            json={"role": role},
        )

        assert response.status_code == 409
    finally:
        cleanup_policy(role)


def test_invalid_network_rejected():
    response = client.post(
        "/api/v1/policies/",
        headers=ADMIN_HEADERS,
        json={
            "role": unique_role(),
            "allowed_networks": ["invalid-network"],
            "allowed_ports": [80],
        },
    )

    assert response.status_code == 422


def test_invalid_port_rejected():
    response = client.post(
        "/api/v1/policies/",
        headers=ADMIN_HEADERS,
        json={
            "role": unique_role(),
            "allowed_networks": ["192.168.1.0/24"],
            "allowed_ports": [70000],
        },
    )

    assert response.status_code == 422


def test_policy_requires_admin_token():
    response = client.get("/api/v1/policies/")

    assert response.status_code == 401


def test_nonexistent_policy_returns_404():
    response = client.put(
        "/api/v1/policies/999999999",
        headers=ADMIN_HEADERS,
        json={"description": "Not found"},
    )

    assert response.status_code == 404
