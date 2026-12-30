
import uuid

from app.core.database import SessionLocal
from app.services.authorization import authorize_device
from app.models import Device, AccessPolicy


def test_unknown_device_denied():
    device_id = f"unknown-{uuid.uuid4().hex}"

    with SessionLocal() as db:
        result = authorize_device(
            db,
            device_id,
            "192.168.1.0/24",
            80
        )

    assert result["authorized"] is False
    assert result["reason"] == "Unknown device"

def test_unapproved_device_denied():
    with SessionLocal() as db:
        device = Device(
            device_id=f"unapproved-{uuid.uuid4().hex}",
            device_name="Test Device",
            public_key="test-key",
            is_approved=False,
            is_revoked=False,
            role="user"
        )
        db.add(device)
        db.commit()

        result = authorize_device(
            db, device.device_id, "192.168.1.0/24", 80
        )

        assert result["authorized"] is False
        assert result["reason"] == "Device not approved"

        db.delete(device)
        db.commit()


def test_revoked_device_denied():
    with SessionLocal() as db:
        device = Device(
            device_id=f"revoked-{uuid.uuid4().hex}",
            device_name="Revoked Device",
            public_key="test-key",
            is_approved=True,
            is_revoked=True,
            role="user"
        )
        db.add(device)
        db.commit()

        result = authorize_device(
            db, device.device_id, "192.168.1.0/24", 80
        )

        assert result["authorized"] is False
        assert result["reason"] == "Device revoked"

        db.delete(device)
        db.commit()


def test_missing_policy_denied():
    with SessionLocal() as db:
        device = Device(
            device_id=f"no-policy-{uuid.uuid4().hex}",
            device_name="No Policy Device",
            public_key="test-key",
            is_approved=True,
            is_revoked=False,
            role="no-policy-role"
        )
        db.add(device)
        db.commit()

        result = authorize_device(
            db, device.device_id, "192.168.1.0/24", 80
        )

        assert result["authorized"] is False
        assert result["reason"] == "No active policy for device role"

        db.delete(device)
        db.commit()
