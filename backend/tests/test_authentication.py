"""Automated tests for device authentication workflow.

Covers:
1. Valid device signature and approved firmware measurement.
2. Invalid signature.
3. Modified signed evidence.
4. Firmware measurement mismatch.
5. Unknown device.
6. Missing challenge.
7. Expired challenge.
8. Replayed challenge or response.
"""

import time
import pytest
from fastapi.testclient import TestClient
from cryptography.hazmat.primitives.asymmetric import ed25519

from app.main import app
from app.crypto import (
    generate_key_pair,
    public_key_to_hex,
    sign_evidence,
    calculate_sha384,
    PROTOCOL_VERSION
)
from app.device_registry import (
    device_registry,
    get_demo_device_keys,
    APPROVED_DEMO_FIRMWARE_HASH
)
from app.replay_protection import replay_manager

client = TestClient(app)


@pytest.fixture
def demo_device_keys():
    return get_demo_device_keys()


def test_01_valid_device_signature_and_approved_firmware(demo_device_keys):
    """Test 1: Valid device signature and approved firmware measurement succeeds."""
    device_id = "SIM-DEV-ZED-001"
    private_key, _ = demo_device_keys

    # Request challenge
    resp = client.post("/api/authentication/challenge", json={"device_id": device_id})
    assert resp.status_code == 200
    challenge_data = resp.json()
    nonce = challenge_data["nonce"]

    # Sign canonical evidence
    now = int(time.time())
    signature = sign_evidence(
        private_key=private_key,
        device_id=device_id,
        nonce=nonce,
        firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
        protocol_version=PROTOCOL_VERSION,
        timestamp=now
    )

    # Submit verification
    verify_resp = client.post("/api/authentication/verify", json={
        "device_id": device_id,
        "nonce": nonce,
        "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": now,
        "signature": signature
    })

    assert verify_resp.status_code == 200
    data = verify_resp.json()
    assert data["authenticated"] is True
    assert data["status"] == "SUCCESS"
    assert data["session_token"] is not None
    assert data["firmware_verified"] is True
    assert data["is_simulated"] is True


def test_02_invalid_signature(demo_device_keys):
    """Test 2: Signed with wrong private key or corrupted signature is rejected."""
    device_id = "SIM-DEV-ZED-001"
    # Generate an unrelated keypair
    wrong_private_key, _ = generate_key_pair()

    resp = client.post("/api/authentication/challenge", json={"device_id": device_id})
    nonce = resp.json()["nonce"]

    now = int(time.time())
    forged_signature = sign_evidence(
        private_key=wrong_private_key,
        device_id=device_id,
        nonce=nonce,
        firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
        protocol_version=PROTOCOL_VERSION,
        timestamp=now
    )

    verify_resp = client.post("/api/authentication/verify", json={
        "device_id": device_id,
        "nonce": nonce,
        "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": now,
        "signature": forged_signature
    })

    assert verify_resp.status_code == 401
    data = verify_resp.json()
    assert data["authenticated"] is False
    assert data["status"] == "REJECTED"
    assert data["reason_code"] == "ERR_INVALID_SIGNATURE"


def test_03_modified_signed_evidence(demo_device_keys):
    """Test 3: Evidence payload modified after signing causes signature verification failure."""
    device_id = "SIM-DEV-ZED-001"
    private_key, _ = demo_device_keys

    resp = client.post("/api/authentication/challenge", json={"device_id": device_id})
    nonce = resp.json()["nonce"]

    now = int(time.time())
    signature = sign_evidence(
        private_key=private_key,
        device_id=device_id,
        nonce=nonce,
        firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
        protocol_version=PROTOCOL_VERSION,
        timestamp=now
    )

    # Tamper with the timestamp in the submitted evidence
    verify_resp = client.post("/api/authentication/verify", json={
        "device_id": device_id,
        "nonce": nonce,
        "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": now + 60,  # Modified after signing!
        "signature": signature
    })

    assert verify_resp.status_code == 401
    data = verify_resp.json()
    assert data["authenticated"] is False
    assert data["reason_code"] == "ERR_INVALID_SIGNATURE"


def test_04_firmware_measurement_mismatch(demo_device_keys):
    """Test 4: Signature is valid but firmware hash doesn't match approved policy."""
    device_id = "SIM-DEV-ZED-001"
    private_key, _ = demo_device_keys

    resp = client.post("/api/authentication/challenge", json={"device_id": device_id})
    nonce = resp.json()["nonce"]

    now = int(time.time())
    tampered_firmware_hash = calculate_sha384("TAMPERED-ROOTKIT-FIRMWARE-IMAGE")

    # Honest signature over the tampered hash
    signature = sign_evidence(
        private_key=private_key,
        device_id=device_id,
        nonce=nonce,
        firmware_measurement=tampered_firmware_hash,
        protocol_version=PROTOCOL_VERSION,
        timestamp=now
    )

    verify_resp = client.post("/api/authentication/verify", json={
        "device_id": device_id,
        "nonce": nonce,
        "firmware_measurement": tampered_firmware_hash,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": now,
        "signature": signature
    })

    assert verify_resp.status_code == 401
    data = verify_resp.json()
    assert data["authenticated"] is False
    assert data["reason_code"] == "ERR_FIRMWARE_MISMATCH"
    assert data["firmware_verified"] is False


def test_05_unknown_device():
    """Test 5: Requesting challenge or verifying unknown device ID is rejected."""
    # Unknown device challenge
    resp = client.post("/api/authentication/challenge", json={"device_id": "UNKNOWN-DEV-999"})
    assert resp.status_code == 404

    # Unknown device verify
    verify_resp = client.post("/api/authentication/verify", json={
        "device_id": "UNKNOWN-DEV-999",
        "nonce": "a" * 64,
        "firmware_measurement": "b" * 96,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": int(time.time()),
        "signature": "c" * 128
    })
    assert verify_resp.status_code == 401
    assert verify_resp.json()["reason_code"] == "ERR_UNKNOWN_DEVICE"


def test_06_missing_challenge():
    """Test 6: Submitting evidence with non-existent challenge nonce is rejected."""
    device_id = "SIM-DEV-ZED-001"
    verify_resp = client.post("/api/authentication/verify", json={
        "device_id": device_id,
        "nonce": "f" * 64,  # Fabricated nonce never generated by server
        "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": int(time.time()),
        "signature": "1" * 128
    })
    assert verify_resp.status_code == 401
    assert verify_resp.json()["reason_code"] == "ERR_CHALLENGE_NOT_FOUND"


def test_07_expired_challenge(demo_device_keys):
    """Test 7: Submitting evidence against an expired challenge is rejected."""
    device_id = "SIM-DEV-ZED-001"
    private_key, _ = demo_device_keys

    # Insert an artificially expired challenge directly or manipulate timestamp
    challenge = replay_manager.create_challenge(device_id)
    nonce = challenge["nonce"]

    # Manually expire the challenge in the DB
    with replay_manager._get_connection() as conn:
        conn.execute("UPDATE challenges SET expires_at = ? WHERE nonce = ?", (time.time() - 10, nonce))
        conn.commit()

    now = int(time.time())
    signature = sign_evidence(
        private_key=private_key,
        device_id=device_id,
        nonce=nonce,
        firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
        protocol_version=PROTOCOL_VERSION,
        timestamp=now
    )

    verify_resp = client.post("/api/authentication/verify", json={
        "device_id": device_id,
        "nonce": nonce,
        "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": now,
        "signature": signature
    })

    assert verify_resp.status_code == 401
    assert verify_resp.json()["reason_code"] == "ERR_CHALLENGE_EXPIRED"


def test_08_replayed_challenge(demo_device_keys):
    """Test 8: Replaying an already-consumed challenge nonce is rejected."""
    device_id = "SIM-DEV-ZED-001"
    private_key, _ = demo_device_keys

    # Issue challenge
    resp = client.post("/api/authentication/challenge", json={"device_id": device_id})
    nonce = resp.json()["nonce"]

    now = int(time.time())
    signature = sign_evidence(
        private_key=private_key,
        device_id=device_id,
        nonce=nonce,
        firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
        protocol_version=PROTOCOL_VERSION,
        timestamp=now
    )

    payload = {
        "device_id": device_id,
        "nonce": nonce,
        "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": now,
        "signature": signature
    }

    # First attempt: SUCCESS
    first_resp = client.post("/api/authentication/verify", json=payload)
    assert first_resp.status_code == 200
    assert first_resp.json()["authenticated"] is True

    # Second attempt (Replay attack): REJECTED
    replay_resp = client.post("/api/authentication/verify", json=payload)
    assert replay_resp.status_code == 401
    assert replay_resp.json()["authenticated"] is False
    assert replay_resp.json()["reason_code"] == "ERR_NONCE_REPLAYED"
