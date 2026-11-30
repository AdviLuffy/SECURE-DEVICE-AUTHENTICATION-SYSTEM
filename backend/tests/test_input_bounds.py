"""Input bounds on authentication evidence (audit item 6 / S6).

Malformed or oversized fields are rejected with 422 before any database lookup or
audit logging, so they can no longer bloat the security-event log. Every value that
could previously verify (including uppercase-hex signatures) is still accepted.
"""

import json
import time

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.crypto import sign_evidence
from app.device_registry import get_demo_device_keys, APPROVED_DEMO_FIRMWARE_HASH

client = TestClient(app)
DEV = "SIM-DEV-ZED-001"
VERIFY = "/api/authentication/verify"


def _signed_evidence(protocol_version="1.0"):
    nonce = client.post("/api/authentication/challenge", json={"device_id": DEV}).json()["nonce"]
    ts = int(time.time())
    priv, _ = get_demo_device_keys()
    sig = sign_evidence(priv, DEV, nonce, APPROVED_DEMO_FIRMWARE_HASH, protocol_version, ts)
    return {"device_id": DEV, "nonce": nonce, "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
            "protocol_version": protocol_version, "timestamp": ts, "signature": sig}


MALFORMED = {
    "nonce_huge": ("nonce", "a" * 200_000),
    "nonce_uppercase": ("nonce", "A" * 64),
    "nonce_non_hex": ("nonce", "z" * 64),
    "nonce_too_long": ("nonce", "a" * 65),
    "signature_short": ("signature", "a" * 127),
    "signature_long": ("signature", "a" * 129),
    "signature_non_hex": ("signature", "z" * 128),
    "signature_huge": ("signature", "a" * 100_000),
    "firmware_non_hex": ("firmware_measurement", "z" * 64),
    "protocol_version_long": ("protocol_version", "1" * 17),
    "protocol_version_huge": ("protocol_version", "x" * 100_000),
    "protocol_version_empty": ("protocol_version", ""),
}


@pytest.mark.parametrize("case", sorted(MALFORMED))
def test_item6_malformed_evidence_rejected_with_422(case):
    field, value = MALFORMED[case]
    evidence = _signed_evidence()
    evidence[field] = value
    assert client.post(VERIFY, json=evidence).status_code == 422


def test_item6_oversized_input_is_not_written_to_audit_log():
    evidence = _signed_evidence()
    marker = "b" * 50_000
    evidence["nonce"] = marker
    client.post(VERIFY, json=evidence)
    events = client.get("/api/security/events", params={"limit": 200},
                        headers={"X-Admin-API-Key": settings.admin_api_key}).json()
    assert all(marker not in json.dumps(e) for e in events)
    assert max(len(json.dumps(e)) for e in events) < 4_000


def test_item6_valid_evidence_still_accepted():
    resp = client.post(VERIFY, json=_signed_evidence())
    assert resp.status_code == 200 and resp.json()["authenticated"] is True


def test_item6_uppercase_hex_signature_still_accepted():
    evidence = _signed_evidence()
    evidence["signature"] = evidence["signature"].upper()
    resp = client.post(VERIFY, json=evidence)
    assert resp.status_code == 200 and resp.json()["authenticated"] is True


def test_item6_uppercase_firmware_hash_still_accepted():
    nonce = client.post("/api/authentication/challenge", json={"device_id": DEV}).json()["nonce"]
    ts = int(time.time())
    priv, _ = get_demo_device_keys()
    fw_upper = APPROVED_DEMO_FIRMWARE_HASH.upper()
    sig = sign_evidence(priv, DEV, nonce, fw_upper, "1.0", ts)  # canonical form lowercases it
    resp = client.post(VERIFY, json={"device_id": DEV, "nonce": nonce, "firmware_measurement": fw_upper,
                                     "protocol_version": "1.0", "timestamp": ts, "signature": sig})
    assert resp.status_code == 200 and resp.json()["authenticated"] is True
