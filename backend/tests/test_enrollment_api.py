import base64
from datetime import datetime, timedelta, timezone
import hashlib
import uuid

from fastapi.testclient import TestClient

from app.core.database import SessionLocal, settings
from app.main import app
from app.models import Device, EnrollmentCode, EnrollmentRequest
from app.services.signature import generate_keypair

client = TestClient(app)
ADMIN_HEADERS = {"X-Admin-Token": settings.admin_api_token}


def _unique_device_id(prefix: str = "enroll-test") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _valid_public_key_b64() -> str:
    public_key, _ = generate_keypair()
    return base64.b64encode(public_key).decode("ascii")


def _cleanup(device_id: str) -> None:
    with SessionLocal() as db:
        db.query(Device).filter(
            Device.device_id == device_id
        ).delete(synchronize_session=False)
        db.query(EnrollmentRequest).filter(
            EnrollmentRequest.device_id == device_id
        ).delete(synchronize_session=False)
        db.query(EnrollmentCode).filter(
            EnrollmentCode.device_id == device_id
        ).delete(synchronize_session=False)
        db.commit()


def _pre_register(device_id: str, expires_in_seconds: int = 600) -> str:
    resp = client.post(
        "/api/v1/enrollment/pre-register",
        headers=ADMIN_HEADERS,
        json={
            "device_id": device_id,
            "expires_in_seconds": expires_in_seconds,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["enrollment_code"]


def test_pre_register_requires_admin_token():
    resp = client.post(
        "/api/v1/enrollment/pre-register",
        json={"device_id": _unique_device_id()},
    )
    assert resp.status_code == 401


def test_pre_register_stores_hash_only_and_invalidates_previous_code():
    device_id = _unique_device_id()

    try:
        code_1 = _pre_register(device_id)
        code_2 = _pre_register(device_id)
        assert code_1 != code_2

        hash_1 = hashlib.sha256(code_1.encode("utf-8")).hexdigest()
        hash_2 = hashlib.sha256(code_2.encode("utf-8")).hexdigest()

        with SessionLocal() as db:
            rec_1 = db.query(EnrollmentCode).filter_by(code_hash=hash_1).first()
            rec_2 = db.query(EnrollmentCode).filter_by(code_hash=hash_2).first()
            assert rec_1 is not None and rec_1.used_at is not None
            assert rec_2 is not None and rec_2.used_at is None
            assert rec_2.code_hash != code_2
            assert db.query(EnrollmentCode).filter_by(code_hash=code_2).first() is None

        # Previous invalidated code cannot be used to enroll.
        pk = _valid_public_key_b64()
        old_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Switch One",
                "public_key": pk,
                "enrollment_code": code_1,
            },
        )
        assert old_resp.status_code == 403
    finally:
        _cleanup(device_id)


def test_pre_register_rejects_already_registered_device():
    device_id = _unique_device_id()

    try:
        with SessionLocal() as db:
            db.add(
                Device(
                    device_id=device_id,
                    device_name="Existing",
                    public_key=_valid_public_key_b64(),
                    role="sensor",
                    is_approved=True,
                    is_revoked=False,
                )
            )
            db.commit()

        resp = client.post(
            "/api/v1/enrollment/pre-register",
            headers=ADMIN_HEADERS,
            json={"device_id": device_id},
        )
        assert resp.status_code == 409
    finally:
        _cleanup(device_id)


def test_enrollment_requires_valid_unexpired_unused_code():
    device_id = _unique_device_id()
    other_device_id = _unique_device_id("other")
    pk = _valid_public_key_b64()

    try:
        # Missing code -> 422
        missing_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Device A",
                "public_key": pk,
            },
        )
        assert missing_resp.status_code == 422

        # Wrong code -> 403
        code = _pre_register(device_id)
        wrong_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Device A",
                "public_key": pk,
                "enrollment_code": "wrong-code",
            },
        )
        assert wrong_resp.status_code == 403

        # Code used with different device_id -> 403
        other_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": other_device_id,
                "device_name": "Device B",
                "public_key": pk,
                "enrollment_code": code,
            },
        )
        assert other_resp.status_code == 403

        # Expired code -> 403
        code_hash = hashlib.sha256(code.encode("utf-8")).hexdigest()
        with SessionLocal() as db:
            record = db.query(EnrollmentCode).filter_by(code_hash=code_hash).first()
            assert record is not None
            record.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
            db.commit()

        expired_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Device A",
                "public_key": pk,
                "enrollment_code": code,
            },
        )
        assert expired_resp.status_code == 403

        # Valid code succeeds once, reuse fails with 403
        fresh_code = _pre_register(device_id)
        ok_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Device A",
                "public_key": pk,
                "enrollment_code": fresh_code,
            },
        )
        assert ok_resp.status_code == 201
        assert ok_resp.json()["status"] == "pending"

        reuse_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Device A",
                "public_key": pk,
                "enrollment_code": fresh_code,
            },
        )
        assert reuse_resp.status_code == 403
    finally:
        _cleanup(device_id)
        _cleanup(other_device_id)


def test_full_enrollment_and_approve_assigns_required_role():
    device_id = _unique_device_id()
    pk = _valid_public_key_b64()

    try:
        code = _pre_register(device_id)
        enroll_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Edge Switch",
                "public_key": pk,
                "enrollment_code": code,
            },
        )
        assert enroll_resp.status_code == 201
        enrollment_id = enroll_resp.json()["id"]

        # Requires admin token
        unauth_resp = client.post(
            f"/api/v1/enrollment/{enrollment_id}/approve",
            json={"role": "edge-switch"},
        )
        assert unauth_resp.status_code == 401

        # Role is required at approval
        no_role_resp = client.post(
            f"/api/v1/enrollment/{enrollment_id}/approve",
            headers=ADMIN_HEADERS,
            json={},
        )
        assert no_role_resp.status_code == 422

        # Approve succeeds without requiring an existing AccessPolicy
        approve_resp = client.post(
            f"/api/v1/enrollment/{enrollment_id}/approve",
            headers=ADMIN_HEADERS,
            json={"role": "edge-switch"},
        )
        assert approve_resp.status_code == 200
        body = approve_resp.json()
        assert body["device_id"] == device_id
        assert body["role"] == "edge-switch"
        assert body["is_approved"] is True
        assert body["is_revoked"] is False

        # Re-approving a non-pending request returns 409
        repeat_resp = client.post(
            f"/api/v1/enrollment/{enrollment_id}/approve",
            headers=ADMIN_HEADERS,
            json={"role": "edge-switch"},
        )
        assert repeat_resp.status_code == 409
    finally:
        _cleanup(device_id)


def test_enrollment_validates_public_key_and_input_lengths():
    device_id = _unique_device_id()
    pk = _valid_public_key_b64()

    try:
        code = _pre_register(device_id)

        # Invalid Base64
        bad_b64 = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Device",
                "public_key": "not-valid-base64!!!",
                "enrollment_code": code,
            },
        )
        assert bad_b64.status_code == 422

        # Valid Base64 but wrong length (not 1952 bytes)
        wrong_size = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Device",
                "public_key": base64.b64encode(b"too-short").decode("ascii"),
                "enrollment_code": code,
            },
        )
        assert wrong_size.status_code == 422

        # Oversized public_key string
        oversized_pk = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Device",
                "public_key": "A" * 4097,
                "enrollment_code": code,
            },
        )
        assert oversized_pk.status_code == 422

        # Blank and oversized device_id / device_name
        assert (
            client.post(
                "/api/v1/enrollment/",
                json={
                    "device_id": "   ",
                    "device_name": "Device",
                    "public_key": pk,
                    "enrollment_code": code,
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/enrollment/",
                json={
                    "device_id": "d" * 101,
                    "device_name": "Device",
                    "public_key": pk,
                    "enrollment_code": code,
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/enrollment/",
                json={
                    "device_id": device_id,
                    "device_name": "n" * 151,
                    "public_key": pk,
                    "enrollment_code": code,
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/enrollment/",
                json={
                    "device_id": device_id,
                    "device_name": "   ",
                    "public_key": pk,
                    "enrollment_code": code,
                },
            ).status_code
            == 422
        )
    finally:
        _cleanup(device_id)


def test_reject_enrollment_and_re_enroll_with_new_code():
    device_id = _unique_device_id()
    pk_1 = _valid_public_key_b64()
    pk_2 = _valid_public_key_b64()

    try:
        code_1 = _pre_register(device_id)
        enroll_1 = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Old Name",
                "public_key": pk_1,
                "enrollment_code": code_1,
            },
        )
        assert enroll_1.status_code == 201
        enrollment_id = enroll_1.json()["id"]

        # Reject requires admin token
        assert (
            client.post(
                f"/api/v1/enrollment/{enrollment_id}/reject",
                json={"reason": "bad metadata"},
            ).status_code
            == 401
        )

        # Reject transitions pending -> rejected
        reject_resp = client.post(
            f"/api/v1/enrollment/{enrollment_id}/reject",
            headers=ADMIN_HEADERS,
            json={"reason": "Invalid device metadata"},
        )
        assert reject_resp.status_code == 200
        assert reject_resp.json()["status"] == "rejected"
        assert reject_resp.json()["rejection_reason"] == "Invalid device metadata"

        # Rejected request cannot be approved or rejected again
        assert (
            client.post(
                f"/api/v1/enrollment/{enrollment_id}/approve",
                headers=ADMIN_HEADERS,
                json={"role": "sensor"},
            ).status_code
            == 409
        )
        assert (
            client.post(
                f"/api/v1/enrollment/{enrollment_id}/reject",
                headers=ADMIN_HEADERS,
            ).status_code
            == 409
        )

        # With a new pre-registration code, re-enrolling reuses the rejected row
        code_2 = _pre_register(device_id)
        enroll_2 = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Corrected Name",
                "public_key": pk_2,
                "enrollment_code": code_2,
            },
        )
        assert enroll_2.status_code == 201
        body = enroll_2.json()
        assert body["id"] == enrollment_id
        assert body["device_name"] == "Corrected Name"
        assert body["status"] == "pending"
        assert body["rejection_reason"] is None

        with SessionLocal() as db:
            row = db.query(EnrollmentRequest).filter_by(id=enrollment_id).first()
            assert row is not None
            assert row.public_key == pk_2

        # Approval now succeeds with the replacement key
        approve_resp = client.post(
            f"/api/v1/enrollment/{enrollment_id}/approve",
            headers=ADMIN_HEADERS,
            json={"role": "sensor"},
        )
        assert approve_resp.status_code == 200
        assert approve_resp.json()["role"] == "sensor"
        assert approve_resp.json()["device_name"] == "Corrected Name"
    finally:
        _cleanup(device_id)


def test_reject_enrollment_without_body():
    device_id = _unique_device_id()

    try:
        code = _pre_register(device_id)
        enroll_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "No Reason Device",
                "public_key": _valid_public_key_b64(),
                "enrollment_code": code,
            },
        )
        assert enroll_resp.status_code == 201
        enrollment_id = enroll_resp.json()["id"]

        reject_resp = client.post(
            f"/api/v1/enrollment/{enrollment_id}/reject",
            headers=ADMIN_HEADERS,
        )
        assert reject_resp.status_code == 200
        assert reject_resp.json()["status"] == "rejected"
        assert reject_resp.json()["rejection_reason"] is None
    finally:
        _cleanup(device_id)


def test_failed_duplicate_enrollment_rolls_back_and_keeps_code_unused():
    device_id = _unique_device_id()
    pk = _valid_public_key_b64()

    try:
        code_1 = _pre_register(device_id)
        first_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "First Attempt",
                "public_key": pk,
                "enrollment_code": code_1,
            },
        )
        assert first_resp.status_code == 201
        enrollment_id = first_resp.json()["id"]

        # Issue a second code while the first request is still pending.
        code_2 = _pre_register(device_id)
        code_2_hash = hashlib.sha256(code_2.encode("utf-8")).hexdigest()

        dup_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Duplicate Attempt",
                "public_key": pk,
                "enrollment_code": code_2,
            },
        )
        assert dup_resp.status_code == 409

        # The failed duplicate must not have consumed code_2.
        with SessionLocal() as db:
            rec = db.query(EnrollmentCode).filter_by(code_hash=code_2_hash).first()
            assert rec is not None
            assert rec.used_at is None

        # After rejecting the pending request, code_2 is still usable.
        assert (
            client.post(
                f"/api/v1/enrollment/{enrollment_id}/reject",
                headers=ADMIN_HEADERS,
            ).status_code
            == 200
        )

        retry_resp = client.post(
            "/api/v1/enrollment/",
            json={
                "device_id": device_id,
                "device_name": "Retry Attempt",
                "public_key": pk,
                "enrollment_code": code_2,
            },
        )
        assert retry_resp.status_code == 201
        with SessionLocal() as db:
            rec = db.query(EnrollmentCode).filter_by(code_hash=code_2_hash).first()
            assert rec is not None
            assert rec.used_at is not None
    finally:
        _cleanup(device_id)
