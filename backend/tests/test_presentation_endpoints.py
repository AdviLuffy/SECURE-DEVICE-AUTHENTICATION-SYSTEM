"""Read-only dashboard endpoints (presentation-ui branch).

GET /api/devices/{id}/latest-login  - latest challenge / attempt / session / trusted measurement
GET /api/security/blocked-summary   - counts of refused requests by type and reason

Both must be read-only, gated like the other telemetry reads, never expose a session
token or its hash, and only report a firmware measurement that the device signed.
"""

import json
import secrets
import sqlite3
import time

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.crypto import (
    generate_key_pair, public_key_to_hex, sign_evidence, PROTOCOL_VERSION, MEASUREMENT_ALG,
)

client = TestClient(app)
ADMIN = {"X-Admin-API-Key": settings.admin_api_key}
GOOD_FW = "a1" * 48
BAD_FW = "b2" * 48


def _register(device_id, hardware_type="ZEDBOARD_PROTOTYPE"):
    priv, pub = generate_key_pair()
    r = client.post("/api/devices/register", headers=ADMIN, json={
        "device_id": device_id, "name": f"test {device_id}", "public_key_hex": public_key_to_hex(pub),
        "expected_firmware_hash": GOOD_FW, "hardware_type": hardware_type})
    assert r.status_code == 200, r.text
    return priv


def _login(device_id, key, measurement=GOOD_FW):
    ch = client.post("/api/authentication/challenge", json={"device_id": device_id})
    assert ch.status_code == 200, ch.text
    nonce, ts = ch.json()["nonce"], int(time.time())
    body = {"device_id": device_id, "nonce": nonce, "firmware_measurement": measurement,
            "measurement_alg": MEASUREMENT_ALG, "protocol_version": PROTOCOL_VERSION, "timestamp": ts,
            "signature": sign_evidence(key, device_id, nonce, measurement, PROTOCOL_VERSION, ts)}
    return client.post("/api/authentication/verify", json=body).json(), nonce


def _latest(device_id, headers=None):
    r = client.get(f"/api/devices/{device_id}/latest-login", headers=headers or {})
    assert r.status_code == 200, r.text
    return r.json()


def _row_counts():
    conn = sqlite3.connect(str(settings.db_path))
    try:
        return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
                for t in ("devices", "challenges", "auth_history", "security_events",
                          "device_sessions", "sensor_readings")}
    finally:
        conn.close()


# ------------------------------------------------------------------ latest-login

def test_latest_login_unknown_device_is_404():
    assert client.get("/api/devices/NO-SUCH-DEVICE/latest-login").status_code == 404


def test_latest_login_empty_for_a_new_device():
    _register("PRES-EMPTY-1")
    data = _latest("PRES-EMPTY-1")
    assert data["device_id"] == "PRES-EMPTY-1" and data["hardware_type"] == "ZEDBOARD_PROTOTYPE"
    assert data["is_simulated"] is False
    assert data["expected_measurement"] == GOOD_FW and data["expected_measurement_alg"] == "SHA-384"
    assert data["challenge"] is None and data["attempt"] is None
    assert data["session"] is None and data["trusted_measurement"] is None


def test_latest_login_after_honest_login():
    key = _register("PRES-HONEST-1")
    result, nonce = _login("PRES-HONEST-1", key)
    assert result["authenticated"] is True
    data = _latest("PRES-HONEST-1")
    assert data["challenge"]["nonce_prefix"] == nonce[:16] and data["challenge"]["used"] is True
    assert data["attempt"]["outcome"] == "SUCCESS" and data["attempt"]["signature_verified"] is True
    s = data["session"]
    assert s["active"] is True and s["revoked"] is False and s["last_seq"] == 0
    assert s["session_id"] == result["session_id"]
    assert s["token_prefix"] == result["session_token"][:12] + "..."  # the existing display prefix
    assert data["trusted_measurement"]["value"] == GOOD_FW
    assert data["trusted_measurement"]["matches_expected"] is True


def test_latest_login_never_exposes_token_hash_or_full_nonce():
    key = _register("PRES-SECRET-1")
    result, nonce = _login("PRES-SECRET-1", key)
    raw = client.get("/api/devices/PRES-SECRET-1/latest-login").text
    assert result["session_token"] not in raw
    assert "token_hash" not in raw
    from app.crypto import calculate_sha256
    assert calculate_sha256(result["session_token"]) not in raw
    assert nonce not in raw  # only the 16-character prefix


def test_impostor_measurement_is_never_reported_as_trusted():
    key = _register("PRES-IMP-1")
    _login("PRES-IMP-1", key)                       # honest first
    impostor_key, _ = generate_key_pair()
    result, _ = _login("PRES-IMP-1", impostor_key, measurement="ee" * 48)
    assert result["reason_code"] == "ERR_INVALID_SIGNATURE"
    data = _latest("PRES-IMP-1")
    assert data["attempt"]["reason_code"] == "ERR_INVALID_SIGNATURE"
    assert data["attempt"]["signature_verified"] is False
    assert "ee" * 48 not in json.dumps(data)        # the impostor's claim is not shown anywhere
    assert data["trusted_measurement"]["value"] == GOOD_FW


def test_malicious_firmware_measurement_is_reported_as_mismatch():
    key = _register("PRES-MAL-1")
    _login("PRES-MAL-1", key)
    result, _ = _login("PRES-MAL-1", key, measurement=BAD_FW)  # valid signature, wrong firmware
    assert result["reason_code"] == "ERR_FIRMWARE_MISMATCH"
    data = _latest("PRES-MAL-1")
    assert data["attempt"]["signature_verified"] is True
    assert data["trusted_measurement"]["value"] == BAD_FW
    assert data["trusted_measurement"]["matches_expected"] is False
    # A signed firmware mismatch revokes the earlier honest session (test_firmware_mismatch_revocation.py).
    assert data["session"]["revoked"] is True and data["session"]["active"] is False


def test_latest_login_for_simulated_device():
    data = _latest("SIM-DEV-ZED-001")
    assert data["is_simulated"] is True and data["hardware_type"] == "SIMULATED"


# ------------------------------------------------------------------ blocked-summary

def _summary(since=None, headers=None):
    params = {} if since is None else {"since": since}
    r = client.get("/api/security/blocked-summary", params=params, headers=headers or {})
    assert r.status_code == 200, r.text
    return r.json()


def _count(summary, event_type, reason):
    return sum(c["count"] for c in summary["counts"]
               if c["event_type"] == event_type and c["reason_code"] == reason)


def test_blocked_summary_counts_each_attack_since_a_time():
    start = time.time() - 0.001
    assert _summary(since=time.time() + 3600)["total"] == 0
    scenarios = {
        "tamper_sig": ("VERIFY_FAILED_SIGNATURE", "ERR_INVALID_SIGNATURE"),
        "tamper_firmware": ("VERIFY_FAILED_FIRMWARE", "ERR_FIRMWARE_MISMATCH"),
        "replay_nonce": ("VERIFY_FAILED_REPLAY_PROTECTION", "ERR_NONCE_REPLAYED"),
        "unauthorized_sensor": ("SENSOR_UNAUTHORIZED", "ERR_MISSING_SESSION_TOKEN"),
        "expired_session": ("SENSOR_UNAUTHORIZED", "ERR_SESSION_EXPIRED"),
        "replayed_reading": ("TELEMETRY_REJECTED_REPLAY", "ERR_SEQUENCE_REPLAYED"),
        "bad_telemetry_signature": ("TELEMETRY_REJECTED_SIGNATURE", "ERR_INVALID_TELEMETRY_SIGNATURE"),
    }
    for scenario in scenarios:
        r = client.post("/api/simulator/execute", params={"scenario": scenario}, headers=ADMIN)
        assert r.status_code == 200, (scenario, r.text)
    data = _summary(since=start)
    for scenario, (event_type, reason) in scenarios.items():
        assert _count(data, event_type, reason) >= 1, (scenario, data)
    assert data["since"] == pytest.approx(start)
    assert data["total"] == sum(c["count"] for c in data["counts"])
    assert data["all_time_total"] >= data["total"]
    # Accepted events are never counted as blocked.
    assert not any(c["event_type"] in ("VERIFY_SUCCESS", "SENSOR_RECORDED", "CHALLENGE_ISSUED")
                   for c in data["counts"])


def test_blocked_summary_all_time_without_since():
    data = _summary()
    assert data["since"] is None and data["total"] == data["all_time_total"]


def test_blocked_summary_rejects_negative_since():
    assert client.get("/api/security/blocked-summary", params={"since": -1}).status_code == 422


# ------------------------------------------------------------------ read-only + gating

def test_presentation_endpoints_are_read_only():
    key = _register("PRES-RO-1")
    _login("PRES-RO-1", key)
    before = _row_counts()
    for _ in range(3):
        _latest("PRES-RO-1")
        _summary()
        _summary(since=0)
    assert _row_counts() == before


@pytest.mark.parametrize("path", ["/api/devices/SIM-DEV-ZED-001/latest-login", "/api/security/blocked-summary"])
def test_presentation_endpoints_require_credentials_when_strict(monkeypatch, path):
    monkeypatch.setattr(settings, "require_telemetry_auth", True)
    assert client.get(path).status_code == 401
    assert client.get(path, headers={"X-Admin-API-Key": "wrong-" + secrets.token_hex(16)}).status_code == 401
    assert client.get(path, headers=ADMIN).status_code == 200


# ------------------------------------------------------------------ re-registration

NEW_FW = "c3" * 48


def _reregister(device_id, key, expected):
    r = client.post("/api/devices/register", headers=ADMIN, json={
        "device_id": device_id, "name": f"test {device_id}", "public_key_hex": public_key_to_hex(key.public_key()),
        "expected_firmware_hash": expected, "hardware_type": "ZEDBOARD_PROTOTYPE"})
    assert r.status_code == 200, r.text


def test_latest_login_reports_registration_time():
    before = time.time()
    _register("PRES-REG-0")
    data = _latest("PRES-REG-0")
    assert before - 1 <= data["registered_at"] <= time.time() + 1


def test_measurement_from_before_a_reregistration_is_not_compared():
    key = _register("PRES-REG-1")
    _login("PRES-REG-1", key)                       # accepted under the old policy (GOOD_FW)
    assert _latest("PRES-REG-1")["trusted_measurement"]["matches_expected"] is True

    _reregister("PRES-REG-1", key, NEW_FW)          # new approved firmware (like DEMO.bat [N])
    data = _latest("PRES-REG-1")
    assert data["expected_measurement"] == NEW_FW
    assert data["registered_at"] > data["attempt"]["timestamp"]
    assert data["trusted_measurement"] is None      # old GOOD_FW login: not judged against NEW_FW

    result, _ = _login("PRES-REG-1", key, measurement=NEW_FW)
    assert result["authenticated"] is True
    tm = _latest("PRES-REG-1")["trusted_measurement"]
    assert tm["value"] == NEW_FW and tm["matches_expected"] is True


def test_mismatch_after_reregistration_is_still_reported():
    key = _register("PRES-REG-2")
    _login("PRES-REG-2", key)
    _reregister("PRES-REG-2", key, NEW_FW)
    result, _ = _login("PRES-REG-2", key, measurement=BAD_FW)
    assert result["reason_code"] == "ERR_FIRMWARE_MISMATCH"
    tm = _latest("PRES-REG-2")["trusted_measurement"]
    assert tm["value"] == BAD_FW and tm["matches_expected"] is False
