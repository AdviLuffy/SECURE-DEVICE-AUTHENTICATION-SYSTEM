# Secure Device Authentication System

A zero-trust cryptographic device identity and firmware attestation gateway designed for edge IoT devices before sensor data ingestion.

> **Hardware Target:** Designed for deployment to a **Xilinx ZedBoard Zynq-7000 XC7Z020** with an integrated **Caliptra open-source Root of Trust (RoT)**.
> **Current Prototype Status:** Software device simulator modeling the exact intended cryptographic challenge-response protocol. Software-generated evidence is explicitly marked as simulated and not hardware-backed.

---

## 1. Project Architecture

The Secure Device Authentication System enforces a strict zero-trust boundary: **no sensor telemetry is ingested unless the device passes cryptographic identity verification, challenge replay protection, and firmware integrity measurement.**

```
   ┌─────────────────────────────────────────────────────────┐
   │             Edge Device (ZedBoard Simulator)            │
   │                                                         │
   │  Private Key (Ed25519)     Firmware Measurement (SHA256) │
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
                                                        (FastAPI + RoT Policy)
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

1. **Digital Signatures:** Ed25519 (RFC 8032) deterministic public-key cryptography. Raw 32-byte public keys registered with verifier; private keys reside solely in edge memory.
2. **Firmware Integrity Measurement:** SHA-256 (FIPS 180-4) measurement compared against server-mandated approved policy baseline.
3. **Replay Protection:** 256-bit cryptographically secure pseudorandom nonces generated with `secrets.token_hex(32)`. Atomic check-and-consume transaction prevents race conditions and re-injection attacks.
4. **Deterministic Canonical Serialization:** Canonical JSON format with alphabetically sorted keys and whitespace-stripped separators (`separators=(',', ':')`). Guarantees zero signature malleability.
5. **Session Authorization:** Ephemeral session tokens (`dauth_<token_urlsafe>`) issued upon successful attestation, strictly bound to the authenticated `device_id`. Submissions using a different device ID or expired session are rejected with HTTP 403 / 401.

---

## 3. API Contract

| Method | Endpoint | Description | Authorization |
|---|---|---|---|
| `GET` | `/api/health` | Health status and cryptographic subsystem check | Public |
| `GET` | `/api/devices` | List registered devices and attestation baselines | Public |
| `POST` | `/api/devices/register` | Register new trusted device | `X-Admin-API-Key` |
| `POST` | `/api/authentication/challenge` | Generate fresh single-use nonce | Public |
| `POST` | `/api/authentication/verify` | Verify signed evidence & issue session token | Public |
| `GET` | `/api/authentication/history` | Audit log of attestation outcomes | Public |
| `POST` | `/api/sensor/readings` | Ingest temperature telemetry | `X-Device-Session-Token` |
| `GET` | `/api/sensor/readings` | Retrieve verified sensor data | Public |
| `POST` | `/api/sensor/sessions/revoke` | Revoke active session token | Public / Admin |
| `GET` | `/api/security/events` | Inspect real-time intrusion & security telemetry | Public |
| `POST` | `/api/simulator/execute` | Trigger simulator test scenarios | Public (Dev Helper) |

---

## 4. Getting Started

### Prerequisites
- **Python 3.11+**. The test suite has been run on Python 3.14 only; compatibility with 3.11–3.13 is checked statically by `tests/test_python_compat.py` (grammar + annotation resolution), not by executing on those versions.
- **Node.js v18+** & **npm**

### Backend Setup

```bash
# Navigate to backend directory
cd backend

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

The backend includes a comprehensive 15-test automated test suite covering all security edge cases:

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
```

---

## 7. Roadmap Before Physical ZedBoard Silicon Integration

1. **Caliptra RoT RTL Instantiation:** Synthesize and instantiate the Caliptra IP core inside the Xilinx Zynq-7000 XC7Z020 programmable logic fabric.
2. **DICE Boot Architecture:** Configure DICE (Device Identifier Composition Engine) so that private keys are derived directly from silicon Unique Device Secret (UDS).
3. **Hardware PCR Registers:** Connect measurement registers to Caliptra's hardware Platform Configuration Registers (PCRs), replacing software-calculated SHA-256 digests.
4. **Physical Sensor Interface:** Bind physical I2C/SPI temperature sensors (e.g. ADT7420 or onboard AMS) to the gated session transmission service.
