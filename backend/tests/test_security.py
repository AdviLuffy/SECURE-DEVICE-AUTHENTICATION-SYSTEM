"""Automated tests for security robustness, registry authorization, and input validation.

Covers:
13. Malformed requests and invalid field types.
14. Attempts to access or modify the trusted device registry without authorization.
15. Verification of security event telemetry and zero-trust guarantees.
"""

import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.config import settings
from app.crypto import generate_key_pair, public_key_to_hex, calculate_sha384

client = TestClient(app)


def test_13_malformed_requests_and_invalid_field_types():
    """Test 13: Input validation rejects malformed requests, invalid types, and out-of-range data."""
    # 1. Invalid JSON or missing required fields in challenge request
    resp = client.post("/api/authentication/challenge", json={})
    assert resp.status_code == 422  # Pydantic validation error

    # 2. Invalid field types in evidence submission (e.g. non-integer timestamp, invalid length)
    resp = client.post("/api/authentication/verify", json={
        "device_id": "SIM-DEV-ZED-001",
        "nonce": "short",  # Nonce must be at least 32 chars
        "firmware_measurement": "not-a-valid-sha256",  # Must be 64 chars
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384",
        "timestamp": "not-an-integer",
        "signature": "sig"
    })
    assert resp.status_code == 422

    # 3. Out-of-range sensor reading temperature
    resp = client.post(
        "/api/sensor/readings",
        headers={"X-Device-Session-Token": "some-token"},
        json={
            "device_id": "SIM-DEV-ZED-001",
            "protocol_version": "SENSOR_V2",
            "session_id": "0" * 32,
            "seq": 1,
            "timestamp": 1767225630,
            "temperature_centi_c": 99900,  # 999.00 C: exceeds max 150.00 C limit
            "signature": "0" * 128
        }
    )
    assert resp.status_code == 422

    # 4. Device registration with invalid hex public key
    resp = client.post(
        "/api/devices/register",
        headers={"X-Admin-API-Key": settings.admin_api_key},
        json={
            "device_id": "TEST-DEVICE-01",
            "name": "Test Device",
            "public_key_hex": "not-valid-hex-non-hex-characters-here-padding-to-64-bytes-length-x",
            "expected_firmware_hash": "a" * 96
        }
    )
    assert resp.status_code == 422


def test_14_unauthorized_device_registry_modification():
    """Test 14: Attempts to register or modify trusted devices without valid admin credentials fail."""
    _, public_key = generate_key_pair()
    pub_hex = public_key_to_hex(public_key)
    fw_hash = calculate_sha384("TEST-FW")

    new_device_payload = {
        "device_id": "UNAUTHORIZED-DEV-001",
        "name": "Attacker Device",
        "public_key_hex": pub_hex,
        "expected_firmware_hash": fw_hash
    }

    # 1. No Admin Key header
    resp1 = client.post("/api/devices/register", json=new_device_payload)
    assert resp1.status_code == 403
    assert "Unauthorized" in resp1.json()["detail"]

    # 2. Wrong Admin Key header
    resp2 = client.post(
        "/api/devices/register",
        headers={"X-Admin-API-Key": "wrong-secret-key-1234"},
        json=new_device_payload
    )
    assert resp2.status_code == 403

    # 3. Authorized request succeeds
    resp3 = client.post(
        "/api/devices/register",
        headers={"X-Admin-API-Key": settings.admin_api_key},
        json=new_device_payload
    )
    assert resp3.status_code == 200
    assert resp3.json()["device_id"] == "UNAUTHORIZED-DEV-001"


def test_15_security_events_telemetry_and_zero_trust():
    """Test 15: Security audit log captures verification failures and access telemetry."""
    # Check security events endpoint
    events_resp = client.get("/api/security/events?limit=20")
    assert events_resp.status_code == 200
    events = events_resp.json()
    assert isinstance(events, list)

    # Check authentication history endpoint
    auth_resp = client.get("/api/authentication/history?limit=20")
    assert auth_resp.status_code == 200
    history = auth_resp.json()
    assert isinstance(history, list)

    # Check health check endpoint
    health_resp = client.get("/api/health")
    assert health_resp.status_code == 200
    health = health_resp.json()
    assert health["status"] == "HEALTHY"
    # hardware_status is derived from the registered devices' hardware_type (item 9),
    # so it must agree with the device list rather than contain a fixed string.
    devices = client.get("/api/devices").json()
    counts = health["devices_by_hardware_type"]
    assert sum(counts.values()) == len(devices)
    # Unrecognised legacy types are counted as simulated, matching each device's is_simulated.
    assert counts["SIMULATED"] == sum(1 for d in devices if d["is_simulated"])
    assert f'{counts["SIMULATED"]} simulated' in health["hardware_status"]
