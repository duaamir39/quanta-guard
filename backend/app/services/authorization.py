
from sqlalchemy.orm import Session

from app.models.device import Device
from app.models.access_policy import AccessPolicy


def authorize_device(
    db: Session,
    device_id: str,
    network: str,
    port: int
) -> dict:

    device = db.query(Device).filter(
        Device.device_id == device_id
    ).first()

    if not device:
        return {
            "authorized": False,
            "reason": "Unknown device"
        }

    if not device.is_approved:
        return {
            "authorized": False,
            "reason": "Device not approved"
        }

    if device.is_revoked:
        return {
            "authorized": False,
            "reason": "Device revoked"
        }

    policy = db.query(AccessPolicy).filter(
        AccessPolicy.role == device.role,
        AccessPolicy.is_active.is_(True)
    ).first()

    if not policy:
        return {
            "authorized": False,
            "reason": "No active policy for device role"
        }

    if network not in policy.allowed_networks:
        return {
            "authorized": False,
            "reason": "Network not allowed"
        }

    if port not in policy.allowed_ports:
        return {
            "authorized": False,
            "reason": "Port not allowed"
        }

    return {
        "authorized": True,
        "reason": "Access granted",
        "role": device.role
    }
