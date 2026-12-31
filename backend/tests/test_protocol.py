import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import os
import threading
import uuid

from cryptography.exceptions import InvalidTag
from fastapi.testclient import TestClient
import pytest

from app.core.database import SessionLocal, settings
from app.main import app
from app.models import AccessPolicy, AuthChallenge, AuthLog, AuthSession, Device
from app.services.identity import (
    get_service_identity,
    load_service_identity,
)
from app.services.protocol import (
    build_challenge_transcript,
    build_response_transcript,
    decrypt_session_token,
    derive_protocol_keys,
    encrypt_key_confirmation,
    encrypt_session_token,
    length_prefix,
)
from app.services.session import purge_expired_challenges
from app.services.signature import generate_keypair, verify_signature
from tests.protocol_helpers import (
    build_verify_payload,
    decrypt_verify_session,
    random_ipv4,
    random_mac,
)

ADMIN_HEADERS = {"X-Admin-Token": settings.admin_api_token}


def _create_device(role: str = "edge", is_approved: bool = True, is_revoked: bool = False):
    public_key, secret_key = generate_keypair()
    device_id = f"proto-{uuid.uuid4().hex[:12]}"
    with SessionLocal() as db:
        db.add(
            Device(
                device_id=device_id,
                device_name="Protocol Test Device",
                public_key=base64.b64encode(public_key).decode("ascii"),
                role=role,
                is_approved=is_approved,
                is_revoked=is_revoked,
            )
        )
        db.commit()
    return device_id, secret_key


def _cleanup(device_ids: list[str], roles: list[str] | None = None):
    with SessionLocal() as db:
        for did in device_ids:
            db.query(AuthSession).filter_by(device_id=did).delete(synchronize_session=False)
            db.query(AuthLog).filter_by(device_id=did).delete(synchronize_session=False)
            db.query(AuthChallenge).filter_by(device_id=did).delete(synchronize_session=False)
            db.query(Device).filter_by(device_id=did).delete(synchronize_session=False)
        for role in roles or []:
            db.query(AccessPolicy).filter_by(role=role).delete(synchronize_session=False)
        db.commit()


def test_transcript_length_prefix_prevents_boundary_shifting():
    assert length_prefix(b"ab") + length_prefix(b"c") != length_prefix(b"a") + length_prefix(b"bc")

    nonce = b"\x11" * 32
    kem_pk = b"\x22" * 1184
    kem_ct = b"\x33" * 1088
    cid = str(uuid.uuid4())
    t1 = build_challenge_transcript(
        device_id="ab",
        challenge_id=cid,
        nonce=nonce,
        kem_public_key=kem_pk,
        expires_at_unix=1700000000,
    )
    t2 = build_challenge_transcript(
        device_id="a",
        challenge_id=cid,
        nonce=nonce,
        kem_public_key=kem_pk,
        expires_at_unix=1700000000,
    )
    assert t1 != t2

    # IPv6 canonicalization produces identical response transcript bytes.
    r_short = build_response_transcript(
        challenge_transcript=t1,
        kem_ciphertext=kem_ct,
        mac_address="AA:BB:CC:DD:EE:FF",
        ip_address="2001:db8::1",
    )
    r_full = build_response_transcript(
        challenge_transcript=t1,
        kem_ciphertext=kem_ct,
        mac_address="aa:bb:cc:dd:ee:ff",
        ip_address="2001:0db8:0000:0000:0000:0000:0000:0001",
    )
    assert r_short == r_full


def test_hkdf_keys_are_domain_separated():
    k_confirm, k_session = derive_protocol_keys(b"\x42" * 32, b"transcript")
    assert len(k_confirm) == 32
    assert len(k_session) == 32
    assert k_confirm != k_session

    sn, sct = encrypt_session_token(k_session, "secret-token", "dev-1", "cid-1")
    assert decrypt_session_token(k_session, sn, sct, "dev-1", "cid-1") == "secret-token"
    with pytest.raises(InvalidTag):
        decrypt_session_token(k_confirm, sn, sct, "dev-1", "cid-1")
    with pytest.raises(InvalidTag):
        decrypt_session_token(k_session, sn, sct, "dev-2", "cid-1")
    with pytest.raises(InvalidTag):
        decrypt_session_token(k_session, sn, sct, "dev-1", "cid-2")


def test_service_identity_loader_fails_closed(tmp_path, monkeypatch):
    bad_priv = tmp_path / "bad.sk"
    bad_pub = tmp_path / "bad.pk"
    bad_priv.write_bytes(b"\x01" * 4032)
    os.chmod(bad_priv, 0o644)  # Too permissive!
    bad_pub.write_bytes(b"\x02" * 1952)

    monkeypatch.setenv("SERVICE_IDENTITY_PRIVATE_KEY_PATH", str(bad_priv))
    monkeypatch.setenv("SERVICE_IDENTITY_PUBLIC_KEY_PATH", str(bad_pub))
    monkeypatch.setenv("CHALLENGE_ENCRYPTION_KEY", base64.b64encode(b"\x03" * 32).decode())
    with pytest.raises(RuntimeError, match="permissions"):
        load_service_identity()

    os.chmod(bad_priv, 0o600)
    bad_pub.write_bytes(b"\x02" * 100)  # Wrong size!
    with pytest.raises(RuntimeError, match="1952"):
        load_service_identity()

    bad_pub.write_bytes(b"\x02" * 1952)
    monkeypatch.setenv("SERVICE_IDENTITY_PRIVATE_KEY_PATH", str(tmp_path / "missing.sk"))
    with pytest.raises(RuntimeError, match="does not exist"):
        load_service_identity()


def test_service_identity_endpoint_and_no_logout_endpoint():
    with TestClient(app) as client:
        id_resp = client.get("/api/v1/auth/service-identity")
        assert id_resp.status_code == 200
        info = id_resp.json()
        assert info["algorithm"] == "ML-DSA-65"
        assert info["public_key"] == get_service_identity().public_key_b64
        assert info["fingerprint_sha256"] == get_service_identity().fingerprint_sha256

        # /auth/logout must not exist (session tokens must never be sent back in cleartext).
        logout_resp = client.post("/api/v1/auth/logout")
        assert logout_resp.status_code in (404, 405)


def test_service_signature_pinning_and_kem_pk_tamper():
    device_id, _ = _create_device()
    wrong_service_pk, _ = generate_keypair()

    try:
        with TestClient(app) as client:
            ch = client.post(f"/api/v1/auth/challenge/{device_id}").json()

        transcript = build_challenge_transcript(
            device_id=ch["device_id"],
            challenge_id=ch["challenge_id"],
            nonce=base64.b64decode(ch["nonce"], validate=True),
            kem_public_key=base64.b64decode(ch["kem_public_key"], validate=True),
            expires_at_unix=ch["expires_at_unix"],
        )
        sig = base64.b64decode(ch["service_signature"], validate=True)

        assert verify_signature(transcript, sig, get_service_identity().public_key) is True
        assert verify_signature(transcript, sig, wrong_service_pk) is False

        tampered_pk = bytearray(base64.b64decode(ch["kem_public_key"], validate=True))
        tampered_pk[0] ^= 0xFF
        tampered_transcript = build_challenge_transcript(
            device_id=ch["device_id"],
            challenge_id=ch["challenge_id"],
            nonce=base64.b64decode(ch["nonce"], validate=True),
            kem_public_key=bytes(tampered_pk),
            expires_at_unix=ch["expires_at_unix"],
        )
        assert verify_signature(tampered_transcript, sig, get_service_identity().public_key) is False
    finally:
        _cleanup([device_id])


def test_concurrent_verify_requests_allow_exactly_one_winner():
    device_id, secret_key = _create_device()

    try:
        with TestClient(app) as client:
            ch = client.post(f"/api/v1/auth/challenge/{device_id}").json()
            challenge_id = ch["challenge_id"]
            payload, _, _ = build_verify_payload(ch, secret_key, random_mac(), random_ipv4())

            barrier = threading.Barrier(2)

            def submit():
                with TestClient(app) as thread_client:
                    barrier.wait()
                    return thread_client.post("/api/v1/auth/verify", json=payload).status_code

            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(submit), pool.submit(submit)]
                statuses = sorted(f.result() for f in futures)

        assert statuses == [200, 401]

        with SessionLocal() as db:
            assert db.query(AuthSession).filter_by(device_id=device_id).count() == 1
            challenge = db.query(AuthChallenge).filter_by(challenge_id=challenge_id).first()
            assert challenge is not None
            assert challenge.used_at is not None
            assert challenge.kem_secret_key_enc is None
    finally:
        _cleanup([device_id])


def test_invalid_signature_does_not_burn_challenge_and_allows_genuine_verify():
    device_id, real_secret = _create_device()
    _, wrong_secret = generate_keypair()
    mac = random_mac()
    ip = random_ipv4()

    try:
        with TestClient(app) as client:
            ch = client.post(f"/api/v1/auth/challenge/{device_id}").json()
            challenge_id = ch["challenge_id"]

            forged_payload, _, _ = build_verify_payload(ch, wrong_secret, mac, ip)
            assert client.post("/api/v1/auth/verify", json=forged_payload).status_code == 401

            # Challenge must remain unconsumed with its wrapped KEM secret intact.
            with SessionLocal() as db:
                row = db.query(AuthChallenge).filter_by(challenge_id=challenge_id).first()
                assert row is not None
                assert row.used_at is None
                assert row.kem_secret_key_enc is not None
                # Wrapped secret must not be raw 2400-byte plaintext ML-KEM secret key.
                assert len(row.kem_secret_key_enc) == 12 + 2400 + 16

            # Tampered kem_ciphertext also fails signature check without burning challenge.
            genuine_payload, _, k_session = build_verify_payload(ch, real_secret, mac, ip)
            tampered_ct = bytearray(base64.b64decode(genuine_payload["kem_ciphertext"]))
            tampered_ct[0] ^= 0xFF
            bad_ct_payload = {
                **genuine_payload,
                "kem_ciphertext": base64.b64encode(bytes(tampered_ct)).decode("ascii"),
            }
            assert client.post("/api/v1/auth/verify", json=bad_ct_payload).status_code == 401

            # Tampered MAC after signing also fails signature check without burning challenge.
            bad_mac_payload = {**genuine_payload, "mac_address": random_mac()}
            assert client.post("/api/v1/auth/verify", json=bad_mac_payload).status_code == 401

            # Genuine payload still succeeds.
            ok_resp = client.post("/api/v1/auth/verify", json=genuine_payload)
            assert ok_resp.status_code == 200
            token = decrypt_verify_session(ok_resp.json(), k_session, device_id, challenge_id)
            assert len(token) > 20
    finally:
        _cleanup([device_id])


def test_tampered_key_confirmation_fails_and_consumes_challenge():
    device_id, secret_key = _create_device()

    try:
        with TestClient(app) as client:
            ch = client.post(f"/api/v1/auth/challenge/{device_id}").json()
            challenge_id = ch["challenge_id"]
            payload, _, _ = build_verify_payload(ch, secret_key, random_mac(), random_ipv4())

            bad_conf = bytearray(base64.b64decode(payload["confirmation_ciphertext"]))
            bad_conf[-1] ^= 0x01
            payload["confirmation_ciphertext"] = base64.b64encode(bytes(bad_conf)).decode("ascii")

            resp = client.post("/api/v1/auth/verify", json=payload)
            assert resp.status_code == 401

        with SessionLocal() as db:
            row = db.query(AuthChallenge).filter_by(challenge_id=challenge_id).first()
            assert row is not None
            assert row.used_at is not None
            assert row.kem_secret_key_enc is None
            assert db.query(AuthSession).filter_by(device_id=device_id).count() == 0
    finally:
        _cleanup([device_id])


def test_single_active_session_per_mac_and_ip_and_same_device_relogin():
    dev_a, sk_a = _create_device(role="role-a")
    dev_b, sk_b = _create_device(role="role-b")
    mac_a, ip_a = random_mac(), random_ipv4()
    mac_b, ip_b = random_mac(), random_ipv4()

    try:
        with TestClient(app) as client:
            # Device A logs in with (mac_a, ip_a).
            ch_a1 = client.post(f"/api/v1/auth/challenge/{dev_a}").json()
            p_a1, _, _ = build_verify_payload(ch_a1, sk_a, mac_a, ip_a)
            assert client.post("/api/v1/auth/verify", json=p_a1).status_code == 200

            # Device B cannot claim Device A's active MAC.
            ch_b1 = client.post(f"/api/v1/auth/challenge/{dev_b}").json()
            p_b1, _, _ = build_verify_payload(ch_b1, sk_b, mac_a, ip_b)
            assert client.post("/api/v1/auth/verify", json=p_b1).status_code == 409

            # Device B cannot claim Device A's active IP.
            ch_b2 = client.post(f"/api/v1/auth/challenge/{dev_b}").json()
            p_b2, _, _ = build_verify_payload(ch_b2, sk_b, mac_b, ip_a)
            assert client.post("/api/v1/auth/verify", json=p_b2).status_code == 409

            # Device A re-authenticating revokes its old session and activates the new one.
            new_ip_a = random_ipv4()
            ch_a2 = client.post(f"/api/v1/auth/challenge/{dev_a}").json()
            p_a2, _, _ = build_verify_payload(ch_a2, sk_a, mac_a, new_ip_a)
            assert client.post("/api/v1/auth/verify", json=p_a2).status_code == 200

            with SessionLocal() as db:
                sessions = db.query(AuthSession).filter_by(device_id=dev_a).all()
                assert len(sessions) == 2
                active = [s for s in sessions if s.revoked_at is None]
                revoked = [s for s in sessions if s.revoked_at is not None]
                assert len(active) == 1 and active[0].ip_address == new_ip_a
                assert len(revoked) == 1 and revoked[0].ip_address == ip_a

            # Old (mac_a, ip_a) is no longer authorized.
            assert (
                client.post(
                    "/api/v1/authorization/check",
                    headers=ADMIN_HEADERS,
                    json={
                        "mac_address": mac_a,
                        "ip_address": ip_a,
                        "network": "192.168.1.0/24",
                        "port": 80,
                    },
                ).status_code
                == 401
            )
    finally:
        _cleanup([dev_a, dev_b])


def test_cross_device_and_cross_challenge_and_unapproved_rejected():
    dev_a, sk_a = _create_device()
    dev_b, _ = _create_device()
    dev_unapproved, _ = _create_device(is_approved=False)

    try:
        with TestClient(app) as client:
            assert client.post(f"/api/v1/auth/challenge/{dev_unapproved}").status_code == 403

            ch_a = client.post(f"/api/v1/auth/challenge/{dev_a}").json()
            ch_b = client.post(f"/api/v1/auth/challenge/{dev_b}").json()
            payload_a, _, _ = build_verify_payload(ch_a, sk_a, random_mac(), random_ipv4())

            # Cross-device substitution
            assert (
                client.post(
                    "/api/v1/auth/verify",
                    json={**payload_a, "device_id": dev_b},
                ).status_code
                == 401
            )
            # Cross-challenge substitution
            assert (
                client.post(
                    "/api/v1/auth/verify",
                    json={**payload_a, "challenge_id": ch_b["challenge_id"]},
                ).status_code
                == 401
            )
    finally:
        _cleanup([dev_a, dev_b, dev_unapproved])


def test_locked_device_reread_rejects_device_revoked_after_preread(monkeypatch):
    import app.api.routes.authentication as auth_route

    device_id, secret_key = _create_device()
    original_verify = auth_route.verify_signature

    def revoke_during_verify(msg, sig, pk):
        result = original_verify(msg, sig, pk)
        with SessionLocal() as other_db:
            other_db.query(Device).filter_by(device_id=device_id).update(
                {"is_revoked": True}, synchronize_session=False
            )
            other_db.commit()
        return result

    monkeypatch.setattr(auth_route, "verify_signature", revoke_during_verify)

    try:
        with TestClient(app) as client:
            ch = client.post(f"/api/v1/auth/challenge/{device_id}").json()
            payload, _, _ = build_verify_payload(ch, secret_key, random_mac(), random_ipv4())
            resp = client.post("/api/v1/auth/verify", json=payload)
            assert resp.status_code == 403

        with SessionLocal() as db:
            assert db.query(AuthSession).filter_by(device_id=device_id).count() == 0
    finally:
        _cleanup([device_id])


def test_fk_safe_purge_expired_challenges():
    dev_id, secret_key = _create_device()

    try:
        with TestClient(app) as client:
            # Challenge 1 backs an active session.
            ch1 = client.post(f"/api/v1/auth/challenge/{dev_id}").json()
            cid1 = ch1["challenge_id"]
            p1, _, _ = build_verify_payload(ch1, secret_key, random_mac(), random_ipv4())
            assert client.post("/api/v1/auth/verify", json=p1).status_code == 200

            # Challenge 2 is unreferenced and expired.
            ch2 = client.post(f"/api/v1/auth/challenge/{dev_id}").json()
            cid2 = ch2["challenge_id"]

        old_time = datetime.now(timezone.utc) - timedelta(hours=2)
        with SessionLocal() as db:
            db.query(AuthChallenge).filter_by(challenge_id=cid1).update({"expires_at": old_time})
            db.query(AuthChallenge).filter_by(challenge_id=cid2).update({"expires_at": old_time})
            db.commit()

            deleted = purge_expired_challenges(db, retention_seconds=3600)
            assert deleted >= 1
            # Unreferenced expired challenge is deleted; active-session challenge is preserved.
            assert db.query(AuthChallenge).filter_by(challenge_id=cid2).first() is None
            assert db.query(AuthChallenge).filter_by(challenge_id=cid1).first() is not None

            # Once the session expires/revokes, purging cid1 succeeds and sets challenge_id=NULL.
            db.query(AuthSession).filter_by(device_id=dev_id).update(
                {"revoked_at": datetime.now(timezone.utc)}
            )
            db.commit()

            purge_expired_challenges(db, retention_seconds=3600)
            assert db.query(AuthChallenge).filter_by(challenge_id=cid1).first() is None
            session_row = db.query(AuthSession).filter_by(device_id=dev_id).first()
            assert session_row is not None
            assert session_row.challenge_id is None
    finally:
        _cleanup([dev_id])


def test_verify_validation_rejects_malformed_inputs():
    valid_base = {
        "device_id": "dev-1",
        "challenge_id": str(uuid.uuid4()),
        "mac_address": "aa:bb:cc:dd:ee:ff",
        "ip_address": "192.168.1.10",
        "kem_ciphertext": base64.b64encode(b"\x01" * 1088).decode("ascii"),
        "device_signature": base64.b64encode(b"\x02" * 3309).decode("ascii"),
        "confirmation_nonce": base64.b64encode(b"\x03" * 12).decode("ascii"),
        "confirmation_ciphertext": base64.b64encode(b"\x04" * 64).decode("ascii"),
    }

    bad_cases = [
        {"challenge_id": "not-a-uuid"},
        {"mac_address": "not-a-mac"},
        {"ip_address": "192.168.1.0/24"},
        {"kem_ciphertext": "!!!bad-b64!!!"},
        {"kem_ciphertext": base64.b64encode(b"\x01" * 100).decode("ascii")},
        {"device_signature": base64.b64encode(b"\x02" * 100).decode("ascii")},
        {"confirmation_nonce": base64.b64encode(b"\x03" * 8).decode("ascii")},
    ]

    with TestClient(app) as client:
        for patch in bad_cases:
            resp = client.post("/api/v1/auth/verify", json={**valid_base, **patch})
            assert resp.status_code == 422, f"Expected 422 for {patch}, got {resp.status_code}"
