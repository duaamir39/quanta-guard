# Quanta Guard Authentication Protocol (`QuantaGuard-Auth-v1`)

> **Scope Statement:** This protocol authenticates SDN devices to the Quanta Guard control-plane service for use with the **Ryu controller adapter** and **mock adapter** only. It does **not** claim to secure native OpenFlow TLS.

This document specifies the Phase 3 mutual post-quantum authentication, key-confirmation, encrypted session-delivery, and session-backed authorization protocol.

---

## 1. Cryptographic Primitives and Exact Sizes

All post-quantum algorithms are provided by `liboqs-python` (exact sizes confirmed against the project's `liboqs-python` environment). Classical primitives are provided by `cryptography`.

| Purpose | Algorithm | Parameter / Output Size |
|---|---|---|
| Long-term identity & mutual signatures | `ML-DSA-65` (FIPS 204) | Public key: `1952` bytes, Secret key: `4032` bytes, Signature: `3309` bytes |
| Ephemeral key encapsulation | `ML-KEM-768` (FIPS 203) | Public key: `1184` bytes, Secret key: `2400` bytes, Ciphertext: `1088` bytes, Shared secret: `32` bytes |
| Key derivation | `HKDF-SHA256` (RFC 5869) | Output keys: `32` bytes each (256-bit, domain-separated by `info`) |
| Key confirmation, session delivery & KEM-key wrapping | `AES-256-GCM` | Key: `32` bytes, Nonce/IV: `12` bytes, Auth tag: `16` bytes |
| Challenge nonce | CSPRNG (`secrets.token_bytes`) | `32` bytes |
| Session & enrollment token hashing | `SHA-256` | `32` bytes (`64` hex chars) |

On the JSON wire format, all binary fields (`nonce`, `kem_public_key`, `kem_ciphertext`, `service_signature`, `device_signature`, `confirmation_nonce`, `confirmation_ciphertext`, `session_nonce`, `session_ciphertext`) are encoded using **strict standard Base64** (decoded with `validate=True`).

---

## 2. Service Long-Term ML-DSA-65 Identity Key

### Storage and Lifecycle
- The backend service holds a single long-term `ML-DSA-65` identity keypair stored **outside the git repository** (for example under `/etc/quanta-guard/keys/` or `~/.config/quanta-guard/keys/`).
- File paths are configured via environment variables in `backend/.env` (never committed):
  - `SERVICE_IDENTITY_PRIVATE_KEY_PATH` — path to the raw `4032`-byte secret key (file mode `0600`, readable only by the service user).
  - `SERVICE_IDENTITY_PUBLIC_KEY_PATH` — path to the raw `1952`-byte public key (file mode `0644`).
- The service loads and validates exact byte lengths (`4032` / `1952`) at startup and **fails closed** (refuses to start) if either file is missing, unreadable, group/world-readable or writable (for the private key), or invalid in length.
- Private key material is never returned by any endpoint, never stored in the database, and never logged.

### Device Pinning
- At enrollment time, the device **pins** the service's long-term `ML-DSA-65` public key obtained via the trusted out-of-band / admin provisioning channel (alongside its one-time enrollment code).
- During every authentication handshake, the device verifies the service's `ML-DSA-65` signature **only** against the pinned public key. Trust-on-first-use (TOFU) during authentication is forbidden.
- If the service identity key is rotated, devices must be explicitly re-provisioned with the new pinned public key; an unpinned key causes the device to abort authentication before encapsulating or signing.
- A read-only convenience endpoint (`GET /api/v1/auth/service-identity`) publishes the Base64-encoded public key and its SHA-256 fingerprint for diagnostics and admin provisioning verification, but devices must never treat an unauthenticated fetch of that endpoint as a trust anchor.

---

## 3. Ephemeral ML-KEM-768 Keys Per Challenge

### Generation
- On every `POST /api/v1/auth/challenge/{device_id}` request for an approved, non-revoked device, the service generates a **fresh** `ML-KEM-768` keypair (`1184`-byte public key, `2400`-byte secret key).
- The `ML-KEM-768` keypair is strictly single-use and bound to one `challenge_id` and one `device_id`.

### Storage at Rest
- To support multi-worker deployments without losing state on restart, the ephemeral KEM secret key is stored in the `auth_challenges` table in a nullable column `kem_secret_key_enc` — **never in plaintext**.
- Before insertion, the `2400`-byte secret key is encrypted with `AES-256-GCM` using a dedicated 32-byte key-encryption key loaded from the environment (`CHALLENGE_ENCRYPTION_KEY`, Base64-encoded, stored only in `backend/.env` / secret manager, outside git):
  - Fresh 12-byte random IV stored alongside the ciphertext (`iv || ciphertext_with_tag`).
  - Associated Data (AAD) bound to `LP(b"QuantaGuard-Auth-v1|kem-wrap") || LP(device_id_utf8) || LP(challenge_id_utf8)` so a wrapped secret key cannot be transplanted across challenge rows.
- A database dump alone does not expose usable KEM secret keys.

### Deletion
The ephemeral KEM secret key (`kem_secret_key_enc`) is deleted (`SET kem_secret_key_enc = NULL`) in every terminal state:
1. **Challenge consumed during `/verify`:** read into memory under `SELECT ... FOR UPDATE` with `populate_existing()`, then cleared (`SET kem_secret_key_enc = NULL`) in the same transaction that sets `used_at = now`.
2. **Expired challenge encountered during `/verify`:** cleared (`SET kem_secret_key_enc = NULL`) and committed before returning `401`.
3. **Periodic / scheduled cleanup:** expired rows with `kem_secret_key_enc IS NOT NULL` immediately have their secret key scrubbed (`NULL`), independent of later row purging (see Section 9 for foreign-key-safe purging).
4. **Device revocation or key re-enrollment:** all unused challenges for that `device_id` immediately have `used_at = now` and `kem_secret_key_enc = NULL`.

In application memory, decrypted secret-key buffers are kept only for the duration of decapsulation and cleared in a `finally` block using a mutable `bytearray` where feasible. *(CPython `bytes` objects returned by `liboqs-python` are immutable and cannot be guaranteed zeroed in freed heap memory, so short lifetime and immediate DB deletion are the primary defenses.)*

---

## 4. Message Sequence

```mermaid
sequenceDiagram
    autonumber
    actor Admin
    participant Device
    participant Service as Quanta Guard Service
    participant DB as PostgreSQL
    participant Adapter as Ryu / Mock Adapter

    Note over Admin,Device: Provisioning (Phase 2 + out-of-band key pinning)
    Admin->>Service: POST /api/v1/enrollment/pre-register
    Service-->>Admin: enrollment_code (shown once)
    Admin-->>Device: enrollment_code + pinned service ML-DSA-65 public key
    Device->>Service: POST /api/v1/enrollment/ (device ML-DSA-65 pubkey + code)
    Admin->>Service: POST /api/v1/enrollment/{id}/approve (role)

    Note over Device,DB: Phase 3 Mutual Authentication
    Device->>Service: POST /api/v1/auth/challenge/{device_id}
    Service->>Service: Generate challenge_id, 32B nonce, fresh ML-KEM-768 keypair
    Service->>Service: Sign C with long-term ML-DSA-65 identity key
    Service->>Service: Wrap KEM secret key with AES-256-GCM (CHALLENGE_ENCRYPTION_KEY)
    Service->>DB: INSERT auth_challenges (kem_secret_key_enc, expires_at_unix, used_at=NULL)
    Service-->>Device: 200 {challenge_id, device_id, nonce, kem_public_key, expires_at_unix, service_signature}

    Device->>Device: Check expiry & verify service_signature over C using pinned service key
    Device->>Device: Encapsulate(kem_public_key) -> (kem_ciphertext, shared_secret)
    Device->>Device: Sign R = C || LP(kem_ciphertext) || LP(mac_bytes) || LP(ip_bytes)
    Device->>Device: HKDF-SHA256(shared_secret, SHA256(R)) -> K_confirm, K_session_delivery
    Device->>Device: AES-256-GCM(K_confirm) encrypt confirmation with AAD(device_id, challenge_id)

    Device->>Service: POST /api/v1/auth/verify {device_id, challenge_id, mac_address, ip_address, kem_ciphertext, device_signature, confirmation_nonce, confirmation_ciphertext}
    Service->>DB: Pre-read Device + AuthChallenge (not yet locked/consumed)
    Service->>Service: Reconstruct C & R from DB challenge + request kem_ciphertext, mac, ip
    Service->>Service: 1. Verify device_signature over R FIRST (no row mutation on failure)
    Service->>DB: 2. BEGIN; lock Device (populate_existing + FOR UPDATE) and re-check approved & not revoked
    Service->>DB: 3. Lock AuthChallenge (populate_existing + FOR UPDATE); check unused & unexpired
    Service->>DB: 4. Save kem_secret_key_enc locally; UPDATE SET used_at=now, kem_secret_key_enc=NULL
    Service->>Service: 5. Unwrap saved kem_secret_key_enc, Decapsulate -> shared_secret
    Service->>Service: 6. HKDF-SHA256 -> K_confirm, K_session_delivery; verify AES-GCM confirmation
    Service->>DB: 7. Advisory lock on MAC/IP; reject (409) if held by another device; revoke same device's old sessions & expired rows
    Service->>Service: 8. Generate session_token; AES-256-GCM(K_session_delivery) encrypt token with AAD(device_id, challenge_id)
    Service->>DB: 9. INSERT auth_sessions (token_hash, mac_address, ip_address, expires_at) + auth_logs; COMMIT
    Service-->>Device: 200 {authenticated: true, session_nonce, session_ciphertext, session_expires_at, session_expires_at_unix, message}
    Device->>Device: Decrypt session_token with K_session_delivery & AAD(device_id, challenge_id)

    Note over Device,Adapter: Authorization (Device never sends session_token to Ryu or back in cleartext)
    Device->>Adapter: Network packet (src_mac, src_ip, in_port)
    Adapter->>Adapter: Record in_port from onboarding packets
    Adapter->>Service: POST /api/v1/authorization/check {mac_address, ip_address, network, port} (X-Admin-Token)
    Service->>DB: Find active auth_sessions row matching mac_address + ip_address
    Service->>DB: Evaluate device approval/revocation + role AccessPolicy (network, port)
    Service-->>Adapter: 200 {authorized: true/false, reason, role, device_id}
    Note over Adapter: Ryu adapter installs OpenFlow rule matching in_port + MAC/IP
```

### Challenge Endpoint Response (`POST /api/v1/auth/challenge/{device_id}`)
```json
{
  "device_id": "sw-edge-01",
  "challenge_id": "6f1c2e7b-3b2a-4d1e-9a8f-1234567890ab",
  "nonce": "<Base64 of 32 random bytes>",
  "kem_public_key": "<Base64 of 1184-byte ML-KEM-768 public key>",
  "expires_at_unix": 1798717260,
  "expires_at": "2026-12-31T11:41:00Z",
  "service_signature": "<Base64 of 3309-byte ML-DSA-65 signature over C>"
}
```
- `challenge_id` is a lowercase canonical UUIDv4 string.
- `expires_at_unix` is the exact UTC Unix epoch timestamp in integer seconds used in the signed transcript (eliminating timezone and fractional-second formatting ambiguity).
- `expires_at` is the corresponding ISO 8601 UTC string for display convenience; never signed or parsed for verification.

### Verify Endpoint Request (`POST /api/v1/auth/verify`)
```json
{
  "device_id": "sw-edge-01",
  "challenge_id": "6f1c2e7b-3b2a-4d1e-9a8f-1234567890ab",
  "mac_address": "aa:bb:cc:dd:ee:ff",
  "ip_address": "192.168.1.10",
  "kem_ciphertext": "<Base64 of 1088-byte ML-KEM-768 ciphertext>",
  "device_signature": "<Base64 of 3309-byte ML-DSA-65 signature over R>",
  "confirmation_nonce": "<Base64 of 12-byte AES-GCM IV>",
  "confirmation_ciphertext": "<Base64 of AES-GCM ciphertext + 16-byte tag>"
}
```
- The client does **not** echo `nonce`, `kem_public_key`, or `expires_at_unix`; the server always reconstructs `C` from the database record identified by `(device_id, challenge_id)`.
- `mac_address` is validated and normalized to canonical lowercase colon-separated 6-octet IEEE 802 format (`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`).
- `ip_address` is validated with `ipaddress.ip_address(...)` (IPv4 or IPv6 only; rejects hostnames, CIDRs, zone IDs, and malformed addresses) and normalized to `str(ip)`.

### Verify Endpoint Response (`POST /api/v1/auth/verify` — `200 OK`)
```json
{
  "authenticated": true,
  "session_nonce": "<Base64 of 12-byte AES-GCM IV>",
  "session_ciphertext": "<Base64 of AES-GCM ciphertext + 16-byte tag>",
  "session_expires_at_unix": 1798717560,
  "session_expires_at": "2026-12-31T11:46:00Z",
  "message": "Device authenticated successfully"
}
```
**No cleartext `session_token` is ever sent over the wire in either direction.**

---

## 5. Exact Length-Prefixed Byte Encoding

Define the unambiguous length-prefix helper:

```text
LP(x) = uint32_be(len(x)) || x
```

where `uint32_be(n)` is the 4-byte unsigned big-endian integer length of `x` in bytes, and `||` denotes raw byte concatenation.

### Field Definitions (exact order)

| # | Field | Byte Encoding | Length (bytes) |
|---|---|---|---|
| 1 | `protocol_label` | UTF-8 bytes of `"QuantaGuard-Auth-v1"` | `19` |
| 2 | `device_id` | UTF-8 bytes of `device_id` | `1..100` |
| 3 | `challenge_id` | ASCII/UTF-8 bytes of canonical lowercase UUIDv4 string | `36` |
| 4 | `nonce` | Raw decoded nonce bytes | `32` |
| 5 | `kem_public_key` | Raw decoded `ML-KEM-768` public key bytes | `1184` |
| 6 | `expiry` | `struct.pack(">Q", expires_at_unix)` (unsigned 64-bit big-endian UTC epoch seconds) | `8` |
| 7 | `kem_ciphertext` | Raw decoded `ML-KEM-768` ciphertext bytes *(device signature only)* | `1088` |
| 8 | `mac_bytes` | Raw 6-byte IEEE 802 MAC address (`bytes.fromhex(mac.replace(":", ""))`) *(device signature only)* | `6` |
| 9 | `ip_bytes` | Packed binary IP address (`ipaddress.ip_address(ip).packed`) *(device signature only)* | `4` (IPv4) or `16` (IPv6) |

### What the Service Signs (`C`)
```text
C = LP(b"QuantaGuard-Auth-v1")
 || LP(device_id.encode("utf-8"))
 || LP(challenge_id.encode("utf-8"))
 || LP(nonce_bytes)
 || LP(kem_public_key_bytes)
 || LP(uint64_be(expires_at_unix))
```
Service computes:
```text
service_signature = ML-DSA-65.Sign(service_identity_secret_key, C)
```

### What the Device Signs (`R`)
```text
R = C
 || LP(kem_ciphertext_bytes)
 || LP(mac_bytes)
 || LP(ip_bytes)
```
Device computes:
```text
device_signature = ML-DSA-65.Sign(device_secret_key, R)
```

### Properties
- **No boundary ambiguity:** Every field is individually prefixed with its 4-byte big-endian byte length, so shifting characters between adjacent fields (e.g., `("ab", "c")` vs `("a", "bc")`) produces strictly different byte sequences.
- **Canonical network identifiers:** Using raw `6`-byte MAC and packed `4`/`16`-byte IP eliminates case, separator, and IPv6-compression ambiguity.
- **Structural domain separation:** The service signs exactly 6 length-prefixed fields (`C`); the device signs those exact 6 fields plus 3 additional length-prefixed fields (`R`, 9 fields total). A service signature cannot be replayed as a device signature or vice versa.
- **Full transcript binding:** Changing `protocol_label`, `device_id`, `challenge_id`, `nonce`, `kem_public_key`, `expires_at_unix`, `kem_ciphertext`, `mac_address`, or `ip_address` invalidates the signature and shifts the HKDF salt.

---

## 6. Key Derivation (`HKDF-SHA256`)

Both sides derive **two distinct `32`-byte keys** from the `ML-KEM-768` shared secret using strict `info` domain separation:

| Parameter | `K_confirm` (device → server) | `K_session_delivery` (server → device) |
|---|---|---|
| `algorithm` | `SHA-256` | `SHA-256` |
| `length` | `32` bytes | `32` bytes |
| `ikm` | `shared_secret` (`32` bytes) | `shared_secret` (`32` bytes) |
| `salt` | `SHA-256(R)` (`32` bytes) | `SHA-256(R)` (`32` bytes) |
| `info` | `b"QuantaGuard-Auth-v1\|key-confirm"` | `b"QuantaGuard-Auth-v1\|session-delivery"` |

Because `salt = SHA-256(R)`, both derived keys are bound to the complete handshake transcript including `kem_public_key`, `kem_ciphertext`, `mac_address`, and `ip_address`. Because the `info` labels differ, compromise or misuse of one direction's key does not affect the other.

---

## 7. AES-256-GCM Key Confirmation and Encrypted Session Delivery

### 7.1 Device → Server: Key Confirmation (`K_confirm`)
Proves the device encapsulated to the server's ephemeral `ML-KEM-768` public key and derived the exact same shared secret bound to `device_id` and `challenge_id`:
- **Key:** `K_confirm` (`32` bytes)
- **Nonce / IV:** `confirmation_nonce = os.urandom(12)` (fresh per verify request)
- **Associated Authenticated Data (`AAD`):**
  ```text
  AAD_confirm = LP(b"QuantaGuard-Auth-v1|confirm")
             || LP(device_id.encode("utf-8"))
             || LP(challenge_id.encode("utf-8"))
  ```
- **Plaintext:**
  ```text
  expected_plaintext = LP(b"client-confirm")
                    || LP(device_id.encode("utf-8"))
                    || LP(challenge_id.encode("utf-8"))
  ```
- **Encryption:** `AES-256-GCM(K_confirm).encrypt(confirmation_nonce, expected_plaintext, AAD_confirm)`
- **Verification (service side):**
  1. Check `len(confirmation_nonce) == 12` and `len(confirmation_ciphertext) == len(expected_plaintext) + 16`.
  2. Decrypt with `AES-256-GCM(K_confirm).decrypt(confirmation_nonce, confirmation_ciphertext, AAD_confirm)`.
  3. On `InvalidTag`, fail authentication (`401`).
  4. Compare decrypted plaintext to `expected_plaintext` using `hmac.compare_digest`.

### 7.2 Server → Device: Encrypted Session Token Delivery (`K_session_delivery`)
The server **never** sends `session_token` in cleartext, and the client **never** sends it back in cleartext:
- **Key:** `K_session_delivery` (`32` bytes) — separate HKDF key from `K_confirm`
- **Nonce / IV:** `session_nonce = os.urandom(12)` (fresh per issued session)
- **Associated Authenticated Data (`AAD`):**
  ```text
  AAD_session = LP(b"QuantaGuard-Auth-v1|session")
             || LP(device_id.encode("utf-8"))
             || LP(challenge_id.encode("utf-8"))
  ```
- **Plaintext:** `session_token.encode("utf-8")` (the CSPRNG `secrets.token_urlsafe(32)` token; only `SHA-256(session_token)` is stored in PostgreSQL)
- **Encryption:** `AES-256-GCM(K_session_delivery).encrypt(session_nonce, session_token.encode("utf-8"), AAD_session)`
- **Device verification:** The device decrypts `session_ciphertext` using `K_session_delivery`, `session_nonce`, and `AAD_session` (rejecting on `InvalidTag`).

Because `AAD_session` binds `device_id` and `challenge_id`, an encrypted session blob cannot be transplanted across devices or challenges, and a passive eavesdropper cannot read `session_token`.

---

## 8. Verification Order and Atomic Nonce Consumption

`POST /api/v1/auth/verify` **must** execute these steps in exact order:

1. **Input validation:** Validate field lengths, canonical UUID format for `challenge_id`, canonical `mac_address` and `ip_address`, strict Base64 decoding (`validate=True`), and exact byte lengths (`kem_ciphertext`: `1088`, `device_signature`: `3309`, `confirmation_nonce`: `12`, `confirmation_ciphertext`: `len(expected_plaintext) + 16`).
2. **Pre-read (non-mutating):** Load `Device` by `device_id` and `AuthChallenge` by `(challenge_id, device_id)`.
   - If device does not exist, is not approved, or is revoked → log internally and return `403`.
   - If challenge does not exist, `used_at IS NOT NULL`, or `kem_secret_key_enc IS NULL` → return `401`.
   - If `expires_at <= now` → clear `kem_secret_key_enc = NULL`, commit, and return `401`.
3. **Reconstruct transcripts:** Build `C` strictly from the stored `AuthChallenge` row (`device_id`, `challenge_id`, `nonce`, `kem_public_key`, `expires_at_unix`), then `R = C || LP(kem_ciphertext_bytes) || LP(mac_bytes) || LP(ip_bytes)`.
4. **Verify device `ML-DSA-65` signature FIRST (before locking, consuming, or decapsulating):**
   - Call `verify_signature(R, device_signature_bytes, device_public_key_bytes)`.
   - If the signature is invalid (or the signature library raises an error, which is logged internally): log `AuthLog(status="failed")` and return `401`.
   - **Critical invariant:** The challenge row's `used_at` and `kem_secret_key_enc` are **not** modified when step 4 fails. An unauthenticated attacker sending forged signatures cannot burn a legitimate device's challenge or trigger KEM decapsulation.
5. **Lock `Device` and `AuthChallenge` with `populate_existing()` and atomically consume the nonce:**
   Inside the transaction, acquire row locks in deterministic order (**`Device` first, then `AuthChallenge`** — matching `revoke` and `re-enroll` to prevent deadlocks) using SQLAlchemy's `.populate_existing().with_for_update()` so ORM identity-map caching never serves stale values:
   - Re-read `Device` with `.populate_existing().with_for_update()`. Require `device is not None and device.is_approved and not device.is_revoked`; otherwise roll back and return `403`.
   - Re-read `AuthChallenge` with `.populate_existing().with_for_update()`. Require `used_at IS NULL AND expires_at > :now AND kem_secret_key_enc IS NOT NULL`; otherwise roll back and return `401`.
   - Copy `kem_secret_key_enc` into a local variable `wrapped_kem_sk`.
   - Clear `used_at = :now` and `kem_secret_key_enc = NULL` in the same transaction (`UPDATE auth_challenges SET used_at = :now, kem_secret_key_enc = NULL WHERE challenge_id = :challenge_id AND device_id = :device_id`).
   *(On PostgreSQL 18+, `UPDATE ... SET used_at = :now, kem_secret_key_enc = NULL WHERE ... AND used_at IS NULL AND expires_at > :now AND kem_secret_key_enc IS NOT NULL RETURNING old.kem_secret_key_enc` is an equivalent alternative; `SELECT ... FOR UPDATE` with `populate_existing()` followed by `UPDATE` works on all PostgreSQL versions.)*
   - **Concurrency guarantee:** If two valid `/verify` requests pass step 4 simultaneously, PostgreSQL serializes them on the row lock. Request 2 blocks until Request 1 commits; upon unblocking under `READ COMMITTED`, Request 2 refreshes the row via `populate_existing()`, sees `used_at IS NOT NULL` and `kem_secret_key_enc IS NULL`, rolls back, and returns `401`. Strictly **one** request wins (`200`) and at most **one** `auth_sessions` row is created.
6. **Decapsulate, derive keys, and verify AES-GCM key confirmation:**
   - Unwrap `wrapped_kem_sk` using `CHALLENGE_ENCRYPTION_KEY` and `AAD_kem_wrap(device_id, challenge_id)`.
   - Decapsulate `kem_ciphertext_bytes` → `shared_secret` (clear mutable secret buffer in `finally`).
   - Derive `K_confirm` and `K_session_delivery` via `HKDF-SHA256` with `salt = SHA-256(R)` and distinct `info` labels.
   - Decrypt and verify `confirmation_ciphertext` using `K_confirm`, `confirmation_nonce`, `AAD_confirm`, and `hmac.compare_digest`.
   - If unwrapping, decapsulation, or key confirmation fails: **commit** the `used_at` and `kem_secret_key_enc = NULL` consumption (preventing repeated decapsulation-oracle attempts against the ephemeral KEM key after a valid device signature), insert `AuthLog(status="failed")`, and return `401`.
7. **Enforce single active session per MAC and per IP:**
   - Acquire sorted transaction-scoped PostgreSQL advisory locks for `f"mac:{mac_address}"` and `f"ip:{ip_address}"` (`pg_advisory_xact_lock`) to eliminate concurrent cross-device claim races.
   - Mark any expired-but-unrevoked sessions (`revoked_at IS NULL AND expires_at <= :now`) matching the MAC or IP as `revoked_at = :now`.
   - Check remaining active sessions (`revoked_at IS NULL AND expires_at > :now`) where `mac_address = :mac OR ip_address = :ip`:
     - If **another device** (`device_id != request.device_id`) holds an active session for either the MAC or the IP: **commit** the challenge consumption and `AuthLog(status="failed", reason="MAC or IP already bound to another active session")`, and return **`409 Conflict`**.
     - If the **same device** holds any active session(s) (whether same or previous MAC/IP): set `revoked_at = :now` on those old sessions and flush so the partial unique indexes (`WHERE revoked_at IS NULL`) remain satisfied.
8. **Issue encrypted session and commit:**
   - Generate `session_token = secrets.token_urlsafe(32)`.
   - Encrypt `session_token` using `AES-256-GCM(K_session_delivery)` with fresh `session_nonce` and `AAD_session(device_id, challenge_id)`.
   - Store only `token_hash = SHA-256(session_token)`, `device_id`, `mac_address`, `ip_address`, `challenge_id`, `issued_at`, and `expires_at = now + SESSION_TTL_SECONDS` in `auth_sessions`.
   - Record `AuthLog(event_type="authentication", status="success")`.
   - `COMMIT` the transaction atomically (challenge consumption + secret deletion + old-session revocation + new session creation + audit log succeed or fail together).
   - Return `200` with `session_nonce`, `session_ciphertext`, `session_expires_at`, and `session_expires_at_unix`.

---

## 9. Short-Lived Session, Foreign-Key-Safe Purging, and Authorization

### `auth_sessions` Table
- `id` — Integer PK, indexed
- `session_id` — `String(36)`, unique, indexed (UUIDv4)
- `device_id` — `String(100)`, FK → `devices.device_id`, indexed, `NOT NULL`
- `mac_address` — `String(17)`, indexed, `NOT NULL` (canonical lowercase `aa:bb:cc:dd:ee:ff` bound from `R`)
- `ip_address` — `String(45)`, indexed, `NOT NULL` (canonical IPv4/IPv6 string bound from `R`)
- `challenge_id` — `String(36)`, FK → `auth_challenges.challenge_id` **`ON DELETE SET NULL`**, unique, **nullable** *(every newly issued session stores its `challenge_id`, enforcing 1:1 with live challenges; PostgreSQL `UNIQUE` allows multiple `NULL`s so purged historical challenges detach cleanly)*
- `token_hash` — `String(64)`, unique, `NOT NULL` (SHA-256 hex digest of the bearer token; plaintext is never stored)
- `issued_at` — `DateTime(timezone=True)`, `NOT NULL`
- `expires_at` — `DateTime(timezone=True)`, `NOT NULL` (short TTL: configurable `SESSION_TTL_SECONDS`, default `300` s / 5 minutes, bounded `60..3600` s)
- `revoked_at` — `DateTime(timezone=True)`, nullable
- **Partial unique indexes** enforcing at most one unrevoked session per MAC and per IP (and at most one per device):
  - `uq_auth_sessions_active_mac` on `(mac_address) WHERE revoked_at IS NULL`
  - `uq_auth_sessions_active_ip` on `(ip_address) WHERE revoked_at IS NULL`

### Safe Purging of Expired Challenges (Foreign-Key Preservation)
Because `auth_sessions.challenge_id` references `auth_challenges.challenge_id`, cleanup runs in two distinct phases that never fail with a foreign-key error and never disrupt an active session:
1. **Immediate secret scrubbing (no deletes):** Whenever a challenge has `expires_at <= now` and `kem_secret_key_enc IS NOT NULL`, run:
   ```sql
   UPDATE auth_challenges
   SET kem_secret_key_enc = NULL
   WHERE expires_at <= :now
     AND kem_secret_key_enc IS NOT NULL;
   ```
2. **Retention purge (after grace window):** Delete `auth_challenges` rows older than `purge_before` (where retention window `>= SESSION_TTL_SECONDS`) **only if** no active session still references them:
   ```sql
   DELETE FROM auth_challenges c
   WHERE c.expires_at < :purge_before
     AND NOT EXISTS (
       SELECT 1
       FROM auth_sessions s
       WHERE s.challenge_id = c.challenge_id
         AND s.revoked_at IS NULL
         AND s.expires_at > :now
     );
   ```
   - Active sessions retain their `challenge_id` link until they expire or are revoked.
   - Ended (expired or revoked) sessions referencing a purged challenge have `auth_sessions.challenge_id` automatically set to `NULL` via `ON DELETE SET NULL`.
   - Expired/revoked `auth_sessions` rows older than the audit retention window can be purged safely in a separate step.

### Session Lifecycle & Revocation Coupling
- Plaintext `session_token` is **never** sent in cleartext in either direction and **never** stored in the database.
- `POST /api/v1/devices/{device_id}/revoke` locks `Device` first, sets `is_revoked = True`, immediately revokes all active sessions for that `device_id` (`revoked_at = now`), and invalidates/scrubs all unused challenges (`used_at = now`, `kem_secret_key_enc = NULL`).
- `POST /api/v1/devices/{device_id}/re-enroll` locks `Device` first, rotates `public_key`, clears `is_revoked`, immediately revokes all active sessions for that `device_id`, and invalidates/scrubs all unused challenges.
- A new successful login by the same device revokes its previous active session(s) atomically inside `/verify`.

### How Authorization Uses the Session (Ryu Knows Only MAC, IP, and `in_port`)
- Devices never send `session_token` to the Ryu controller adapter, and the service exposes no cleartext token endpoint (no `/auth/logout`, no `X-Device-Session` header).
- The Ryu adapter records `in_port` from the device's onboarding packets.
- When authorizing traffic, the Ryu adapter (or mock adapter) queries `POST /api/v1/authorization/check` using its controller token (`X-Admin-Token` in Phase 3; separate restricted Ryu adapter token in Phase 4) with JSON body:
  ```json
  {
    "mac_address": "aa:bb:cc:dd:ee:ff",
    "ip_address": "192.168.1.10",
    "network": "192.168.1.0/24",
    "port": 443
  }
  ```
- The service looks up the single active session matching normalized `(mac_address, ip_address)` (`revoked_at IS NULL AND expires_at > now`):
  - If no active matching session exists, the service logs `AuthLog(event_type="authorization", status="failed", reason="No active matching session")` and returns **`401 Unauthorized`** with detail `"No active matching device session"`.
  - If a matching active session exists, the service resolves `device_id = session.device_id`, checks that the device is approved and not revoked, evaluates the device role's active `AccessPolicy` (`network`, `port`), logs the result, and returns `200 OK`:
    ```json
    {
      "authorized": true,
      "reason": "Access granted",
      "role": "edge-switch",
      "device_id": "sw-edge-01"
    }
    ```
  - Policy denials (wrong network, wrong port, missing active policy, unapproved/revoked device) return `200 OK` with `authorized: false`, `reason`, and `device_id`.

### Security Limits (MAC/IP Spoofing & `in_port`)
- **MAC/IP spoofing limitation:** Because the Ryu adapter does not hold a per-packet cryptographic authenticator, an attacker on the same L2 broadcast domain who observes an admitted device's active `(MAC, IP)` pair can spoof those headers for the duration of the short-lived session.
- **Mitigations within Quanta Guard's scope:**
  - Single active session per MAC and per IP prevents another authenticated device from hijacking an active binding.
  - Short session TTL (default `300` s) limits the spoofing window.
  - Device revocation immediately terminates the session and triggers flow removal in the adapter.
  - **The Ryu adapter records `in_port` from the onboarding packets and installs OpenFlow flow rules that also match `in_port`**, blocking off-port spoofing from other switch ports.
- **What remains out of scope:** MAC/IP/`in_port` matching does not stop an attacker who physically shares the same unmanaged hub/port as an admitted host, does not provide link-layer encryption/authenticity (unlike MACsec/IPsec/802.1X), and does **not** secure native OpenFlow TLS.

---

## 10. Error Responses

Client-facing responses avoid revealing cryptographic internals or oracle details; specific diagnostic reasons are recorded only in `auth_logs` / server logs.

| Condition | HTTP Status | Client Response `detail` | Internal Log Reason |
|---|---|---|---|
| Schema validation error (bad Base64, wrong byte sizes, invalid UUID/MAC/IP, oversized field) | `422` | Pydantic validation error | — |
| Unknown, unapproved, or revoked device on `/challenge` or `/verify` (including revoked during locked re-check) | `403` | `"Device not authorized"` | Specific reason (`unknown`, `unapproved`, `revoked`) |
| Missing, expired, already used, or KEM-deleted challenge | `401` | `"Authentication failed"` | Specific reason (`challenge_missing`, `challenge_expired`, `challenge_reused`) |
| Invalid device `ML-DSA-65` signature or signature library exception | `401` | `"Authentication failed"` | `invalid_signature` or logged library exception |
| Concurrent loser on locked `AuthChallenge` re-read | `401` | `"Authentication failed"` | `challenge_reused_concurrent` |
| KEM unwrap / decapsulation failure or AES-GCM key-confirmation mismatch | `401` | `"Authentication failed"` | `key_confirmation_failed` |
| `mac_address` or `ip_address` already bound to another device's active session | `409` | `"MAC or IP address already in use"` | `mac_or_ip_already_claimed` |
| No active session matching `(mac_address, ip_address)` on `/authorization/check` | `401` | `"No active matching device session"` | `no_active_matching_session` |
| Valid matching session, but role policy denies network/port or device state fails | `200` | `{"authorized": false, "reason": ..., "device_id": ...}` | Specific policy/device reason |
| Service identity key missing/corrupt | Startup fails | Service does not start (fails closed) | Error logged at startup |

*(Phase 4 will further unify authentication errors so unknown devices cannot be enumerated via status codes.)*

---

## 11. Threat Model, Attacks, and Verification Tests

| # | Attack / Failure Mode | Defense in Protocol | Verification Test |
|---|---|---|---|
| 1 | **Replay of valid `verify` request** | Single-use challenge nonce; `used_at` set and `kem_secret_key_enc` cleared under `populate_existing()` + `FOR UPDATE` | Issue challenge, complete valid `verify` (`200`), replay exact payload → `401`, no second session created |
| 2 | **Two concurrent `verify` requests (TOCTOU race)** | Locked `Device` & `AuthChallenge` re-read with `populate_existing()` + `FOR UPDATE`, then `UPDATE SET used_at=now, kem_secret_key_enc=NULL` | Spawn 2 threads with the exact same valid payload behind a barrier → sorted statuses are `[200, 401]`, `kem_secret_key_enc IS NULL`, exactly `1` `auth_sessions` row |
| 3 | **Expired challenge** | `expires_at > now` checked on pre-read and while holding `FOR UPDATE` lock; secret scrubbed | Backdate `expires_at` past `now`, submit valid signature + confirmation → `401` and `kem_secret_key_enc IS NULL` |
| 4 | **Revoked device (including concurrent revoke during verify)** | Checked on `/challenge`, pre-read, locked `Device` re-read (`populate_existing()`), and `/authorization/check`; revocation revokes sessions and scrubs unused challenges | Revoke after challenge issued → `/challenge` & `/verify` return `403`; revoke after session issued → `/authorization/check` returns `401`; unit/integration test verifies locked re-read rejects a device revoked after pre-read |
| 5 | **Key re-enrollment leaves old session/challenge valid** | Re-enrollment locks `Device`, scrubs/invalidates unused challenges, and revokes all active sessions | Issue challenge + session, revoke, re-enroll with new key → old challenge fails, old session returns `401`, old key fails, new key succeeds |
| 6 | **Forged / wrong device `ML-DSA-65` signature** | Server verifies `ML-DSA-65` signature over `R` before locking/consuming/decapsulating | Sign `R` with wrong key → `401` |
| 7 | **Challenge griefing / DoS via invalid signature** | Signature verification runs **before** consuming the nonce or clearing `kem_secret_key_enc` | Submit forged signature (`401`), assert `used_at IS NULL` and `kem_secret_key_enc IS NOT NULL`, then submit genuine response → `200` |
| 8 | **Impersonated service (MITM fake challenge)** | Device verifies `service_signature` over `C` against pinned long-term `ML-DSA-65` public key | Test client helper rejects `service_signature` under wrong/unpinned service key |
| 9 | **Cross-device substitution** | `device_id` is in `C`, `R`, HKDF salt `SHA-256(R)`, challenge lookup, confirmation `AAD`+plaintext, and session `AAD` | Submit Device A's challenge signed/confirmed as Device B → `401`/`403` |
| 10 | **Cross-challenge substitution** | `challenge_id` and `nonce` are in `C`, `R`, HKDF salt, confirmation `AAD`+plaintext, and session `AAD` | Use signature/confirmation from challenge 1 against challenge 2 → `401` |
| 11 | **Tampered `kem_public_key` or `kem_ciphertext`** | `kem_public_key` signed in `C` and read from DB; `kem_ciphertext` signed in `R` and hashed into HKDF salt | Flip 1 byte in `kem_public_key` (service signature fails) or `kem_ciphertext` (device signature fails, `401`, challenge unconsumed) |
| 12 | **Tampered `confirmation_ciphertext` or `confirmation_nonce` (or wrong `AAD`)** | `AES-256-GCM` tag bound to `AAD_confirm(device_id, challenge_id)` + constant-time plaintext check | Flip 1 bit in `confirmation_ciphertext` or `confirmation_nonce` → `401`, challenge consumed (`used_at` set, `kem_secret_key_enc` cleared) |
| 13 | **Confirmation reflection across devices/challenges** | `AAD_confirm` and plaintext bind `device_id` and `challenge_id`; `K_confirm` binds `SHA-256(R)` | Reuse confirmation blob for another `(device_id, challenge_id)` → `401` |
| 14 | **Cleartext or tampered `session_token` delivery** | `session_token` encrypted with separate HKDF key `K_session_delivery` + `AES-256-GCM` + `AAD_session(device_id, challenge_id)`; no `/auth/logout` or `X-Device-Session` endpoint exists | Assert response has no `session_token` field, decrypt succeeds with `K_session_delivery`, fails with `K_confirm` or wrong `AAD`/device/challenge, DB stores only SHA-256 hash |
| 15 | **MAC/IP mismatch or hijacking across devices** | `mac_bytes` and `ip_bytes` signed in `R`, hashed into HKDF salt, unique active session per MAC and per IP via advisory lock + partial unique indexes; same-device re-login revokes prior session | (a) Mutate MAC/IP after signing `R` → `401` (challenge unconsumed); (b) Device B claims Device A's active MAC or IP → `409`; (c) Same device re-authenticates → old session revoked, new session active; (d) `/authorization/check` with matching `(mac, ip)` returns `200` + `device_id`, wrong pair returns `401` |
| 16 | **Transcript field-boundary shifting** | `LP(x) = uint32_be(len(x)) \|\| x` on every field; raw `6`-byte MAC & packed `4`/`16`-byte IP | Unit test: `("ab", "c")` ≠ `("a", "bc")`, IPv6 canonicalization equivalence, and exact byte-level vector check |
| 17 | **Purging expired challenges breaks `auth_sessions` FK** | `auth_sessions.challenge_id` uses `ON DELETE SET NULL` (nullable); scrub secrets first; delete only rows with no active session | Active session prevents deletion of its challenge while expired unreferenced challenge is deleted; after session expires/revokes, purging succeeds and sets `challenge_id = NULL` |
| 18 | **Unapproved device** | Approval check on `/challenge` and `/verify` | Request challenge and verify for `is_approved=False` device → `403` |
| 19 | **Malformed Base64 / wrong byte lengths / invalid MAC or IP / oversized fields** | Pydantic validators with strict Base64 and exact FIPS 203/204 & network byte lengths | Send bad Base64, wrong `kem_ciphertext` (≠1088), wrong `device_signature` (≠3309), wrong `confirmation_nonce` (≠12), invalid MAC, invalid IP → `422` |
| 20 | **Database dump exposing ephemeral KEM secret keys** | `kem_secret_key_enc` wrapped with `AES-256-GCM` (`CHALLENGE_ENCRYPTION_KEY`) + bound `AAD`; cleared on use/expiry | Verify DB column does not contain raw `2400`-byte secret key and is `NULL` immediately after `/verify` or expiry |
| 21 | **Compromised / missing service identity key in repo or startup** | Key stored outside git; startup fails closed on missing, permissive, or invalid-length key | Unit test startup loader rejects missing path, world-readable private key, or wrong byte length |
