"""Firmware mismatch revokes the device's sessions (docs/PROTOCOL.md 4.4).

When /api/authentication/verify fails with ERR_FIRMWARE_MISMATCH, the evidence signature
was already verified against the registered key, so the device itself is running
non-approved firmware: every active session of that device is revoked and a CRITICAL
SESSIONS_REVOKED_FIRMWARE_MISMATCH event is logged.

Failures that happen before the signature is trusted (impostor key, unknown device,
nonce problems) and the timestamp check must NOT revoke anything: otherwise anyone could
log the genuine device out.
"""

import json
import sqlite3
import time

from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.crypto import (
    generate_key_pair, public_key_to_hex, sign_evidence, PROTOCOL_VERSION, MEASUREMENT_ALG,
)
from telemetry_helpers import signed_reading, post_reading

client = TestClient(app)
ADMIN = {"X-Admin-API-Key": settings.admin_api_key}
GOOD_FW = "a1" * 48
BAD_FW = "b2" * 48
EVENT = "SESSIONS_REVOKED_FIRMWARE_MISMATCH"


def _register(device_id):
    priv, pub = generate_key_pair()
    r = client.post("/api/devices/register", headers=ADMIN, json={
        "device_id": device_id, "name": f"test {device_id}", "public_key_hex": public_key_to_hex(pub),
        "expected_firmware_hash": GOOD_FW, "hardware_type": "ZEDBOARD_PROTOTYPE"})
    assert r.status_code == 200, r.text
    return priv


def _evidence(device_id, key, measurement, nonce=None, ts=None):
    if nonce is None:
        ch = client.post("/api/authentication/challenge", json={"device_id": device_id})
        assert ch.status_code == 200, ch.text
        nonce = ch.json()["nonce"]
    ts = int(time.time()) if ts is None else ts
    return {"device_id": device_id, "nonce": nonce, "firmware_measurement": measurement,
            "measurement_alg": MEASUREMENT_ALG, "protocol_version": PROTOCOL_VERSION, "timestamp": ts,
            "signature": sign_evidence(key, device_id, nonce, measurement, PROTOCOL_VERSION, ts)}


def _verify(body):
    return client.post("/api/authentication/verify", json=body)


def _honest_login(device_id, key):
    r = _verify(_evidence(device_id, key, GOOD_FW))
    body = r.json()
    assert r.status_code == 200 and body["authenticated"], body
    return body["session_token"], body["session_id"]


def _reading(device_id, key, token, session_id, seq):
    return post_reading(client, token, signed_reading(session_id, seq, device_id=device_id, private_key=key))


def _events(device_id, event_type=EVENT):
    conn = sqlite3.connect(str(settings.db_path))
    try:
        rows = conn.execute(
            "SELECT severity, reason_code, details_json FROM security_events WHERE device_id = ? AND event_type = ?",
            (device_id, event_type)).fetchall()
    finally:
        conn.close()
    return [(sev, reason, json.loads(details)) for sev, reason, details in rows]


# ------------------------------------------------------------------ revocation happens

def test_firmware_mismatch_revokes_the_honest_session_and_readings_are_rejected():
    dev = "FWREV-1"
    key = _register(dev)
    token, sid = _honest_login(dev, key)
    assert _reading(dev, key, token, sid, 1).status_code == 200

    r = _verify(_evidence(dev, key, BAD_FW))  # signed by the real key, wrong firmware
    assert r.status_code == 401 and r.json()["reason_code"] == "ERR_FIRMWARE_MISMATCH"

    rej = _reading(dev, key, token, sid, 2)
    assert rej.status_code == 401, rej.text
    assert "ERR_SESSION_REVOKED" in rej.text

    assert _events(dev) == [("CRITICAL", "ERR_FIRMWARE_MISMATCH", {"sessions_revoked": 1})]

    latest = client.get(f"/api/devices/{dev}/latest-login").json()
    assert latest["attempt"]["reason_code"] == "ERR_FIRMWARE_MISMATCH"
    assert latest["session"]["revoked"] is True and latest["session"]["active"] is False


def test_mismatch_revokes_every_active_session_of_that_device_only():
    dev, other = "FWREV-2", "FWREV-2-OTHER"
    key, other_key = _register(dev), _register(other)
    sessions = [_honest_login(dev, key) for _ in range(2)]
    o_token, o_sid = _honest_login(other, other_key)

    assert _verify(_evidence(dev, key, BAD_FW)).json()["reason_code"] == "ERR_FIRMWARE_MISMATCH"

    for token, sid in sessions:
        assert _reading(dev, key, token, sid, 1).status_code == 401
    assert _events(dev)[0][2] == {"sessions_revoked": 2}
    # The other device is untouched.
    assert _reading(other, other_key, o_token, o_sid, 1).status_code == 200
    assert _events(other) == []


def test_mismatch_with_no_active_session_still_logs_the_event():
    dev = "FWREV-3"
    key = _register(dev)
    assert _verify(_evidence(dev, key, BAD_FW)).json()["reason_code"] == "ERR_FIRMWARE_MISMATCH"
    assert _events(dev) == [("CRITICAL", "ERR_FIRMWARE_MISMATCH", {"sessions_revoked": 0})]


def test_honest_firmware_can_log_in_again_after_the_mismatch():
    dev = "FWREV-4"
    key = _register(dev)
    _honest_login(dev, key)
    _verify(_evidence(dev, key, BAD_FW))
    token, sid = _honest_login(dev, key)
    assert _reading(dev, key, token, sid, 1).status_code == 200


# ------------------------------------------------------------------ no revocation

def test_impostor_signature_failure_does_not_revoke_the_genuine_session():
    dev = "FWREV-IMP"
    key = _register(dev)
    token, sid = _honest_login(dev, key)
    impostor, _ = generate_key_pair()

    # Wrong key, with and without the wrong firmware: rejected on the signature.
    for fw in (BAD_FW, GOOD_FW):
        r = _verify(_evidence(dev, impostor, fw))
        assert r.status_code == 401 and r.json()["reason_code"] == "ERR_INVALID_SIGNATURE"

    assert _reading(dev, key, token, sid, 1).status_code == 200
    assert _events(dev) == []


def test_nonce_failures_do_not_revoke():
    dev = "FWREV-NONCE"
    key = _register(dev)
    token, sid = _honest_login(dev, key)

    # Unknown challenge, correctly signed by the real key with bad firmware.
    r = _verify(_evidence(dev, key, BAD_FW, nonce="00" * 32))
    assert r.status_code == 401 and r.json()["reason_code"] == "ERR_CHALLENGE_NOT_FOUND"

    # Replayed nonce: the first use succeeds, the replay carries bad firmware.
    body = _evidence(dev, key, GOOD_FW)
    assert _verify(body).status_code == 200
    replay = _evidence(dev, key, BAD_FW, nonce=body["nonce"])
    r = _verify(replay)
    assert r.status_code == 401 and r.json()["reason_code"] == "ERR_NONCE_REPLAYED"

    # Challenge issued to another device.
    other = "FWREV-NONCE-OTHER"
    _register(other)
    foreign = client.post("/api/authentication/challenge", json={"device_id": other}).json()["nonce"]
    r = _verify(_evidence(dev, key, BAD_FW, nonce=foreign))
    assert r.status_code == 401 and r.json()["reason_code"] == "ERR_CHALLENGE_DEVICE_MISMATCH"

    assert _reading(dev, key, token, sid, 1).status_code == 200
    assert _events(dev) == []


def test_timestamp_failure_does_not_revoke():
    dev = "FWREV-TS"
    key = _register(dev)
    token, sid = _honest_login(dev, key)
    r = _verify(_evidence(dev, key, BAD_FW, ts=int(time.time()) - 3600))
    assert r.status_code == 401 and r.json()["reason_code"] == "ERR_TIMESTAMP_OUT_OF_RANGE"
    assert _reading(dev, key, token, sid, 1).status_code == 200
    assert _events(dev) == []


def test_unknown_device_does_not_revoke_anything():
    dev = "FWREV-KNOWN"
    key = _register(dev)
    token, sid = _honest_login(dev, key)
    stranger, _ = generate_key_pair()
    r = _verify(_evidence("FWREV-NOT-REGISTERED", stranger, BAD_FW, nonce="00" * 32))
    assert r.status_code == 401 and r.json()["reason_code"] == "ERR_UNKNOWN_DEVICE"
    assert _reading(dev, key, token, sid, 1).status_code == 200
    assert _events("FWREV-NOT-REGISTERED") == []
