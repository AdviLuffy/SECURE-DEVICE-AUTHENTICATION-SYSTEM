# Secure Device Authentication System

Prototype secure device authentication system for a Zynq-7000 ZedBoard. Ed25519 challenge-response authentication with replay protection; sensor readings accepted only from authenticated sessions. Verified on a real ZedBoard (Phase 2C): BME280 temperature sensor and a Caliptra-derived SHA-512/384 hash accelerator in the FPGA fabric. Keys are currently held in software.

> **Hardware:** Digilent ZedBoard (Zynq-7000 XC7Z020) with a BME280 temperature sensor and a Caliptra-derived SHA-512/384 hash accelerator in the FPGA fabric. Keys are held in software (a compiled-in demo key).
> **Current status:** verified on the real board (Phase 2C, 2026-12-06): the board (`ZED-PROTO-001`, labelled ZedBoard Prototype) logs in and sends signed readings through the UART gateway. The tests and the dashboard's lab tools also use a simulated device (`SIM-DEV-ZED-001`, labelled Simulated) whose demo key is held by a server-side simulator.

---

## 1. Project Architecture

The Secure Device Authentication System enforces a strict zero-trust boundary: **no sensor telemetry is ingested unless the device passes Ed25519 signature verification over a fresh single-use nonce and its reported firmware measurement matches the approved value.**

```
   ┌─────────────────────────────────────────────────────────┐
   │                 Edge Device (Simulated)                 │
   │                                                         │
   │  Private Key (Ed25519)    Firmware Measurement (SHA-384) │
   └────────────────────────────┬────────────────────────────┘
                                │
        1. POST /api/authentication/challenge (device_id)
        ◄───────────────────────┴────────────────────────────┐
        2. Nonce (256-bit CSPRNG, 60s TTL)                   │
        ────────────────────────────────────────────────────►│
                                                             │
        3. POST /api/authentication/verify                   │
           (Canonical Evidence + Ed25519 Signature)          ▼
        ◄─────────────────────────────────────────────  Server Gateway
                                                        (FastAPI + firmware policy)
        4. Atomic Nonce Consumption (Replay check)           │
        5. Ed25519 Public Key Verification                   │
        6. Firmware Measurement Policy Check                 │
        7. Issue Ephemeral Session Token (300s TTL)          │
        ────────────────────────────────────────────────────►│
                                                             │
        8. POST /api/sensor/readings                         ▼
           (X-Device-Session-Token: dauth_...)         Gated Telemetry Ingestion
        ◄───────────────────────────────────────────── (Accepted & Audited)
```

---

## 2. Cryptographic Protocol Specifications

1. **Digital Signatures:** Ed25519 (RFC 8032) deterministic public-key cryptography. Raw 32-byte public keys registered with verifier. Keys are currently held in software: the simulated device's demo key is held by the server-side simulator.
2. **Firmware Integrity Measurement:** SHA-384 (FIPS 180-4) measurement, 96 lowercase hex characters with `measurement_alg: "SHA-384"`, compared against the server's approved policy value (reported by the device; not a hardware-measured boot).
3. **Replay Protection:** 256-bit cryptographically secure pseudorandom nonces generated with `secrets.token_hex(32)`. Atomic check-and-consume transaction prevents race conditions and re-injection attacks.
4. **Deterministic Canonical Serialization (AUTH_V2):** The signed message is canonical JSON with sorted keys, no whitespace, ASCII only, lowercase hex and an integer timestamp, so bare-metal C firmware can rebuild it with `snprintf`. The exact byte layout and a test vector are in [`docs/PROTOCOL.md`](docs/PROTOCOL.md). AUTH_V1 / SHA-256 evidence is rejected. Device and server sign and verify exactly the same bytes.
5. **Evidence Freshness:** The signed evidence timestamp must be within ±30 s of server time (`ERR_TIMESTAMP_OUT_OF_RANGE`), checked after the signature is verified.
6. **Signed Telemetry (SENSOR_V2):** Each temperature reading is signed by the device's Ed25519 key over canonical JSON containing `device_id`, the session's public `session_id` (random, not derived from the token), a per-session `seq` (strictly increasing from 1, gaps allowed), `timestamp` (±30 s) and `temperature_centi_c` (integer hundredths of a degree, −5000…15000). The token travels only in the request header. Rejections: `ERR_INVALID_TELEMETRY_SIGNATURE`, `ERR_SEQUENCE_REPLAYED`, `ERR_SEQUENCE_OUT_OF_ORDER`, `ERR_SESSION_BINDING_MISMATCH`, `ERR_TIMESTAMP_OUT_OF_RANGE`. Byte layout and test vector: [`docs/PROTOCOL.md`](docs/PROTOCOL.md).
7. **Session Authorization:** Ephemeral session tokens (`dauth_<token_urlsafe>`) issued upon successful attestation, strictly bound to the authenticated `device_id`. Submissions using a different device ID or expired session are rejected with HTTP 403 / 401.

---

## 3. API Contract

| Method | Endpoint | Description | Authorization |
|---|---|---|---|
| `GET` | `/api/health` | Health status and cryptographic subsystem check | Public |
| `GET` | `/api/devices` | List registered devices and attestation baselines | Public |
| `POST` | `/api/devices/register` | Register new trusted device | `X-Admin-API-Key` |
| `POST` | `/api/authentication/challenge` | Generate fresh single-use nonce | Public |
| `POST` | `/api/authentication/verify` | Verify signed evidence & issue session token | Public |
| `GET` | `/api/authentication/history` | Audit log of attestation outcomes | Open in development; session token or `X-Admin-API-Key` when `APP_ENV=production` or `REQUIRE_TELEMETRY_AUTH=true` |
| `POST` | `/api/sensor/readings` | Ingest one signed SENSOR_V2 temperature reading | `X-Device-Session-Token` + Ed25519-signed body |
| `GET` | `/api/sensor/readings` | Retrieve verified sensor data | Open in development; session token or `X-Admin-API-Key` when `APP_ENV=production` or `REQUIRE_TELEMETRY_AUTH=true` |
| `POST` | `/api/sensor/sessions/revoke` | Revoke active session token | The session's own token, or `X-Admin-API-Key` |
| `GET` | `/api/security/events` | Inspect real-time intrusion & security telemetry | Open in development; session token or `X-Admin-API-Key` when `APP_ENV=production` or `REQUIRE_TELEMETRY_AUTH=true` |
| `POST` | `/api/simulator/execute` | Trigger simulator test scenarios | Loopback clients only (outside production), or `X-Admin-API-Key` |

---

## 4. Getting Started

### Prerequisites
- **Python 3.11+**. The test suite has been run on Python 3.14 only; compatibility with 3.11–3.13 is checked statically by `tests/test_python_compat.py` (grammar + annotation resolution), not by executing on those versions.
- **Node.js v18+** & **npm**

### Backend Setup

```bash
# Navigate to backend directory
cd backend

# Create your local config and set ADMIN_API_KEY in it.
# The backend refuses to start if the key is missing, shorter than 32
# characters, or a published default. Generate one with:
#   python -c "import secrets; print(secrets.token_urlsafe(32))"
cp .env.example .env

# Install dependencies
pip install -r requirements.txt

# Start backend server
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

The backend API will be available at `http://127.0.0.1:8000`. Interactive OpenAPI documentation is available at `http://127.0.0.1:8000/docs`.

### Frontend Setup

```bash
# Navigate to frontend directory
cd frontend

# Install dependencies
npm install

# Start Vite development server
npm run dev
```

The Command Center will be available at `http://localhost:5173`.

---

## 5. Automated Tests

The backend test suite (227 tests at the time of writing) runs against a temporary database, so it never touches `backend/secure_auth.db`:

```bash
cd backend
python -m pytest -v
```

### Verified Test Cases:
1. `test_01_valid_device_signature_and_approved_firmware` — Honest attestation succeeds.
2. `test_02_invalid_signature` — Wrong key or corrupted signature rejected with `ERR_INVALID_SIGNATURE`.
3. `test_03_modified_signed_evidence` — Payload tampered post-signing rejected.
4. `test_04_firmware_measurement_mismatch` — Rootkit or unauthorized hash rejected with `ERR_FIRMWARE_MISMATCH`.
5. `test_05_unknown_device` — Unregistered device ID rejected with `ERR_UNKNOWN_DEVICE`.
6. `test_06_missing_challenge` — Fabricated challenge nonce rejected with `ERR_CHALLENGE_NOT_FOUND`.
7. `test_07_expired_challenge` — Challenge older than TTL rejected with `ERR_CHALLENGE_EXPIRED`.
8. `test_08_replayed_challenge` — Consumed nonce re-injection rejected with `ERR_NONCE_REPLAYED`.
9. `test_09_sensor_submission_before_authentication` — Sensor submission without session token rejected (HTTP 401).
10. `test_10_sensor_submission_after_session_expiration_or_revocation` — Revoked or expired session rejected (HTTP 401).
11. `test_11_sensor_submission_using_another_device_identity` — Device ID session spoofing rejected (HTTP 403).
12. `test_12_valid_sensor_submission_after_authentication` — Gated telemetry ingestion verified.
13. `test_13_malformed_requests_and_invalid_field_types` — Pydantic boundary validation enforced.
14. `test_14_unauthorized_device_registry_modification` — Modifying registry without `X-Admin-API-Key` rejected (HTTP 403).
15. `test_15_security_events_telemetry_and_zero_trust` — Audit trail records and telemetry verified.

Newer test files cover the audit fixes: `test_session_token_exposure.py`, `test_session_revocation_scope.py`, `test_simulator_endpoint_hardening.py`, `test_db_isolation.py`, `test_admin_key_policy.py`, `test_python_compat.py`, `test_input_bounds.py`, `test_error_leakage.py`, `test_hardware_labelling.py`, `test_demo_scenarios.py`, `test_protocol_v2.py` (including the `docs/PROTOCOL.md` test vector), `test_telemetry_v2.py` (signed readings, sequence numbers, telemetry test vector), `test_uart_gateway.py` (UART gateway + device emulator end to end).

---

## 6. Standalone Device Simulator CLI

You can run the device simulator directly from the command line to simulate honest flows or attacks:

```bash
# Honest attestation and temperature telemetry
python -m simulator.device_simulator --honest

# Simulate forged signature attack
python -m simulator.device_simulator --tamper-signature

# Simulate tampered firmware rootkit
python -m simulator.device_simulator --tamper-firmware

# Simulate nonce replay attack
python -m simulator.device_simulator --replay-nonce

# Simulate unauthenticated sensor data submission
python -m simulator.device_simulator --unauthorized-sensor

# Send the same signed reading twice (sequence-number replay)
python -m simulator.device_simulator --replay-reading
```

---

## 7. ZedBoard Path: UART Gateway, Device Emulator, Registration

The board talks to a PC gateway over the PS UART (115200 8N1, one JSON object per line);
the gateway forwards to this server over HTTP. It **only forwards**: it never signs, never
holds the device key, and keeps the session token to itself (the token never crosses the
UART and is never logged). Link specification and an example exchange:
[`docs/PROTOCOL.md` section 7](docs/PROTOCOL.md).

```bash
# Whole chain without the board, in one process (gateway + device emulator over an
# in-process pipe, against a running backend). The emulator uses the public demo key
# and is labelled Simulated.
python -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3

# Real board: gateway on the ZedBoard's serial port (needs pyserial: pip install pyserial)
python -m gateway.uart_gateway --port COM5 --backend http://127.0.0.1:8000 --log gateway.log

# Operator replay test: type r + Enter in the gateway console (or start it with
# --replay-after N) to re-send the last forwarded reading unchanged. The server must reject
# it with ERR_SEQUENCE_REPLAYED; it shows in the dashboard's security events and in the
# gateway log as "OPERATOR REPLAY TEST". Without the board:
python -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3 --replay-after 2

# Operator tamper test: t + Enter in the gateway console (or --tamper-after N) alters the
# next reading by +10.00 C without re-signing; expect ERR_INVALID_TELEMETRY_SIGNATURE.
python -m gateway.device_emulator --backend http://127.0.0.1:8000 --readings 3 --tamper-after 1

# Impostor: claims a device_id but signs with a freshly generated random key; expect the
# login to be rejected (ERR_INVALID_SIGNATURE, or ERR_UNKNOWN_DEVICE if the id is not registered).
python -m gateway.device_emulator --backend http://127.0.0.1:8000 --impostor --device-id ZED-PROTO-001

# Unauthenticated client: one well-formed reading with no session token; expect 401 and
# ERR_MISSING_SESSION_TOKEN.
python scripts/demo_unauthenticated_post.py --backend http://127.0.0.1:8000
```

The full presentation sequence (which window, which command, expected result) is in
[`docs/DEMO_SCRIPT.md`](docs/DEMO_SCRIPT.md).

```bash
# Register the real board as ZEDBOARD_PROTOTYPE. Copy gateway/zedboard_device.example.json,
# fill in the public key and the expected SHA-384 measurement printed by the firmware,
# set ADMIN_API_KEY in the environment, then:
python -m gateway.register_zedboard --device-file zedboard_device.json --dry-run
python -m gateway.register_zedboard --device-file zedboard_device.json
```

## 8. Roadmap

**Verified on the real board (Phase 2C, 2026-12-06)**
- Cortex-A9 firmware implementing UART_V1, AUTH_V2 and SENSOR_V2 on the ZedBoard, registered as
  `ZED-PROTO-001` (`ZEDBOARD_PROTOTYPE`) with `gateway/register_zedboard.py`.
- Firmware measurement computed by the Caliptra-derived SHA-512/384 accelerator in the FPGA fabric
  (not a full Caliptra RoT) and reported in the signed login: honest build `33ea1f43…a895`.
- Login and signed BME280 readings accepted through `gateway/uart_gateway.py` (finger test:
  27.4 → 32.0 °C).
- Malicious firmware build (`33e23c52…42c30`): 17 of 17 logins rejected with `ERR_FIRMWARE_MISMATCH`.
- Gateway operator tests: replay rejected with `ERR_SEQUENCE_REPLAYED`; tamper (27.60 → 37.60 °C)
  rejected with `ERR_INVALID_TELEMETRY_SIGNATURE` and not stored.
- Link loss followed by an automatic re-login.

**Also done in software**
- Device emulator with impostor mode, `scripts/demo_unauthenticated_post.py`, and the demo sequence
  in `docs/DEMO_SCRIPT.md`.
- Presentation dashboard: live temperature chart, real latest-login strip, firmware integrity
  panel, BLOCKED banner and threat counter, full-screen `#present` mode.

**Known issue**
- After a gateway restart the board can get stuck on a garbled line. Demo rule: after restarting
  the gateway, always reload the board firmware.

**Not done**
- Keys are held in software (a compiled-in demo key); there is no protected key storage.
