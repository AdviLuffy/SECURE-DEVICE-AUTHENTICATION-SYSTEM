"""Information leakage in verification failures (audit item 7 / S7).

Failure responses and security events must not reveal the approved firmware
measurement, the device's registered public key, or the submitted signature.
Reason codes and the device's own claimed measurement are kept for auditing.
"""

import json
import time

from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.crypto import sign_evidence, calculate_sha384
from app.device_registry import device_registry, get_demo_device_keys, APPROVED_DEMO_FIRMWARE_HASH

client = TestClient(app)
DEV = "SIM-DEV-ZED-001"


def _challenge():
    return client.post("/api/authentication/challenge", json={"device_id": DEV}).json()["nonce"]


def _events():
    return client.get("/api/security/events", params={"limit": 200},
                      headers={"X-Admin-API-Key": settings.admin_api_key}).json()


def _latest(event_type):
    return next(e for e in _events() if e["event_type"] == event_type)


def test_item7_firmware_mismatch_does_not_reveal_policy_hash():
    nonce, ts = _challenge(), int(time.time())
    bad_fw = calculate_sha384("TAMPERED-FIRMWARE-FOR-LEAK-TEST")
    sig = sign_evidence(get_demo_device_keys()[0], DEV, nonce, bad_fw, "AUTH_V2", ts)
    resp = client.post("/api/authentication/verify", json={
        "device_id": DEV, "nonce": nonce, "firmware_measurement": bad_fw,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384", "timestamp": ts, "signature": sig})
    assert resp.status_code == 401
    assert resp.json()["reason_code"] == "ERR_FIRMWARE_MISMATCH"
    expected = APPROVED_DEMO_FIRMWARE_HASH
    assert expected[:12] not in resp.text  # not even a prefix in the HTTP response

    event = _latest("VERIFY_FAILED_FIRMWARE")
    assert expected[:12] not in json.dumps(event)
    assert event["details"] == {"submitted_firmware_hash": bad_fw}  # device's claim kept for audit


def test_item7_signature_failure_event_has_no_key_or_signature():
    nonce, ts = _challenge(), int(time.time())
    sig = sign_evidence(get_demo_device_keys()[0], DEV, nonce, APPROVED_DEMO_FIRMWARE_HASH, "AUTH_V2", ts)
    forged = ("00" if sig[:2] != "00" else "ff") + sig[2:]
    resp = client.post("/api/authentication/verify", json={
        "device_id": DEV, "nonce": nonce, "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384", "timestamp": ts, "signature": forged})
    assert resp.status_code == 401
    assert resp.json()["reason_code"] == "ERR_INVALID_SIGNATURE"

    event = _latest("VERIFY_FAILED_SIGNATURE")
    text = json.dumps(event)
    public_key_hex = device_registry.get_device(DEV)["public_key_hex"]
    assert public_key_hex not in text
    assert forged not in text
    assert event["reason_code"] == "ERR_INVALID_SIGNATURE"
    assert event["details"] == {"device_id": DEV}
