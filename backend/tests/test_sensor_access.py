"""Automated tests for sensor telemetry access control.

Covers:
9. Sensor submission before authentication.
10. Sensor submission after session expiration or revocation.
11. Sensor submission using another device's identity.
12. Valid sensor submission after authentication.
"""

import time
import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.crypto import sign_evidence, PROTOCOL_VERSION
from app.device_registry import get_demo_device_keys, APPROVED_DEMO_FIRMWARE_HASH
from app.sensor_service import sensor_service
from telemetry_helpers import login, signed_reading, post_reading

client = TestClient(app)


def authenticate_demo_device() -> str:
    """Helper to authenticate demo device and return active session token."""
    device_id = "SIM-DEV-ZED-001"
    private_key, _ = get_demo_device_keys()

    challenge_resp = client.post("/api/authentication/challenge", json={"device_id": device_id})
    nonce = challenge_resp.json()["nonce"]

    now = int(time.time())
    sig = sign_evidence(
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
        "signature": sig
    })
    assert verify_resp.status_code == 200
    return verify_resp.json()["session_token"]


def test_09_sensor_submission_before_authentication():
    """Test 9: Attempting to submit sensor readings without an authenticated session fails."""
    body = signed_reading("0" * 32, 1, 2340)  # correctly signed, but no session token sent
    resp = post_reading(client, None, body)
    assert resp.status_code == 401
    assert "Authentication required" in resp.json()["detail"]


def test_10_sensor_submission_after_session_expiration_or_revocation():
    """Test 10: Sensor submission fails after session is revoked or expired."""
    session_token, session_id = login(client)

    # Explicitly revoke the session token
    revoke_resp = client.post(
        f"/api/sensor/sessions/revoke?session_token={session_token}"
    )
    assert revoke_resp.status_code == 200

    # Attempt to post a correctly signed reading with the revoked session
    resp = post_reading(client, session_token, signed_reading(session_id, 1, 2510))
    assert resp.status_code == 401
    assert "ERR_SESSION_REVOKED" in resp.json()["detail"]

    # Test expired session
    fresh_session, fresh_id = login(client)
    # Force expire in DB
    sensor_service.expire_session_for_test(fresh_session)

    exp_resp = post_reading(client, fresh_session, signed_reading(fresh_id, 1, 2510))
    assert exp_resp.status_code == 401
    assert "ERR_SESSION_EXPIRED" in exp_resp.json()["detail"]


def test_11_sensor_submission_using_another_device_identity():
    """Test 11: Attempting to submit sensor data under device B using device A's session fails."""
    # Obtain session bound to SIM-DEV-ZED-001
    session_token, session_id = login(client)

    # Attempt to spoof a different device ID in the (signed) payload
    spoofed_device_id = "ROGUE-DEVICE-SPOOF-007"
    resp = post_reading(client, session_token,
                        signed_reading(session_id, 1, 2800, device_id=spoofed_device_id))
    assert resp.status_code == 403
    assert "does not match the authenticated session" in resp.json()["detail"]


def test_12_valid_sensor_submission_after_authentication():
    """Test 12: Submitting a signed SENSOR_V2 reading with a matching valid session succeeds."""
    device_id = "SIM-DEV-ZED-001"
    session_token, session_id = login(client)

    resp = post_reading(client, session_token, signed_reading(session_id, 1, 2460))
    assert resp.status_code == 200
    reading = resp.json()
    assert reading["device_id"] == device_id
    assert reading["temperature_celsius"] == 24.6
    assert reading["temperature_centi_c"] == 2460
    assert reading["seq"] == 1 and reading["session_id"] == session_id
    assert reading["is_simulated"] is True
    assert reading["integrity_verified"] is True
    # Only the non-secret session prefix is returned, never the raw bearer token (audit item 1).
    assert reading["authenticated_session_id"] == session_token[:12] + "..."
    assert session_token not in resp.text

    # Verify reading appears in query list
    list_resp = client.get(f"/api/sensor/readings?device_id={device_id}")
    assert list_resp.status_code == 200
    items = list_resp.json()
    assert any(item["id"] == reading["id"] for item in items)
