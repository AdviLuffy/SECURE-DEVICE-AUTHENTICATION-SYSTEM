"""AUTH_V2 protocol (audit item 11).

- The test vector in docs/PROTOCOL.md is checked against the server code, so the
  document and the implementation cannot drift apart.
- Canonical bytes are exact, ASCII, and equal to sorted-key compact JSON.
- AUTH_V1 / SHA-256 / uppercase / non-integer evidence is rejected (422).
- Evidence timestamps outside +/-30 s are rejected with ERR_TIMESTAMP_OUT_OF_RANGE.
- The demo device's legacy SHA-256 policy is migrated once, only when it matches.
"""

import hashlib
import json
import sqlite3
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings, AUTH_TIMESTAMP_MAX_DRIFT_SECONDS
from app.crypto import (
    canonicalize_evidence, sign_evidence, verify_signature, public_key_to_hex,
    calculate_sha256, PROTOCOL_VERSION, MEASUREMENT_ALG,
)
from app.authentication_service import timestamp_within_window
from app.device_registry import (
    DeviceRegistry, device_registry, get_demo_device_keys, migrate_demo_device_to_sha384,
    APPROVED_DEMO_FIRMWARE, APPROVED_DEMO_FIRMWARE_HASH, LEGACY_DEMO_FIRMWARE_HASH_SHA256,
    DEMO_DEVICE_ID, DEMO_DEVICE_SEED_BYTES,
)

client = TestClient(app)
ADMIN = {"X-Admin-API-Key": settings.admin_api_key}
DOC = Path(__file__).resolve().parent.parent.parent / "docs" / "PROTOCOL.md"
VERIFY = "/api/authentication/verify"


def _doc_vector():
    text = DOC.read_text(encoding="utf-8")
    block = text.split("```testvector\n", 1)[1].split("\n```", 1)[0]
    return dict(line.split(": ", 1) for line in block.splitlines())


def _evidence(ts=None, **overrides):
    nonce = client.post("/api/authentication/challenge", json={"device_id": DEMO_DEVICE_ID}).json()["nonce"]
    ts = int(time.time()) if ts is None else ts
    sig = sign_evidence(get_demo_device_keys()[0], DEMO_DEVICE_ID, nonce, APPROVED_DEMO_FIRMWARE_HASH,
                        PROTOCOL_VERSION, ts)
    ev = {"device_id": DEMO_DEVICE_ID, "nonce": nonce, "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
          "measurement_alg": MEASUREMENT_ALG, "protocol_version": PROTOCOL_VERSION,
          "timestamp": ts, "signature": sig}
    ev.update(overrides)
    return ev


# ------------------------------------------------------------- test vector

def test_item11_doc_test_vector_matches_implementation():
    v = _doc_vector()
    seed = bytes.fromhex(v["seed_hex"])
    assert seed == DEMO_DEVICE_SEED_BYTES
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    assert public_key_to_hex(priv.public_key()) == v["public_key_hex"]
    assert v["firmware_input"] == APPROVED_DEMO_FIRMWARE
    assert hashlib.sha384(v["firmware_input"].encode("ascii")).hexdigest() == v["firmware_measurement"]
    assert v["firmware_measurement"] == APPROVED_DEMO_FIRMWARE_HASH

    msg = canonicalize_evidence(v["device_id"], v["nonce"], v["firmware_measurement"],
                                PROTOCOL_VERSION, int(v["timestamp"]))
    assert msg == v["message"].encode("ascii")
    assert len(msg) == int(v["message_len"])
    assert hashlib.sha256(msg).hexdigest() == v["message_sha256"]

    sig = sign_evidence(priv, v["device_id"], v["nonce"], v["firmware_measurement"],
                        PROTOCOL_VERSION, int(v["timestamp"]))
    assert sig == v["signature"]  # Ed25519 is deterministic
    priv.public_key().verify(bytes.fromhex(v["signature"]), v["message"].encode("ascii"))
    assert verify_signature(v["public_key_hex"], v["device_id"], v["nonce"], v["firmware_measurement"],
                            PROTOCOL_VERSION, int(v["timestamp"]), v["signature"])


def test_item11_canonical_bytes_equal_sorted_compact_json():
    v = _doc_vector()
    as_json = json.dumps({
        "device_id": v["device_id"], "firmware_measurement": v["firmware_measurement"],
        "measurement_alg": "SHA-384", "nonce": v["nonce"], "protocol_version": "AUTH_V2",
        "timestamp": int(v["timestamp"]),
    }, sort_keys=True, separators=(",", ":")).encode("ascii")
    assert as_json == v["message"].encode("ascii")


@pytest.mark.parametrize("device_id,ts", [("SIM-DEV-ZED-001", 1767225600), ("abc", 7), ("X" * 64, 99999999999)])
def test_item11_message_length_formula(device_id, ts):
    msg = canonicalize_evidence(device_id, "0" * 64, "a" * 96, PROTOCOL_VERSION, ts)
    assert len(msg) == 283 + len(device_id) + len(str(ts))
    assert b" " not in msg and b"\n" not in msg


@pytest.mark.parametrize("kwargs", [
    {"protocol_version": "1.0"},
    {"measurement_alg": "SHA-256"},
    {"firmware_measurement": "A" * 96},
    {"firmware_measurement": "a" * 64},
    {"nonce": "A" * 64},
    {"timestamp": True},
    {"timestamp": 1767225600.0},
    {"timestamp": "1767225600"},
    {"device_id": 'bad"id'},
])
def test_item11_canonicalize_rejects_non_conforming_input(kwargs):
    args = dict(device_id="SIM-DEV-ZED-001", nonce="0" * 64, firmware_measurement="a" * 96,
                protocol_version=PROTOCOL_VERSION, timestamp=1767225600)
    args.update(kwargs)
    with pytest.raises(ValueError):
        canonicalize_evidence(**args)


# ------------------------------------------------------------- endpoint format rules

def test_item11_valid_auth_v2_login_accepted():
    resp = client.post(VERIFY, json=_evidence())
    assert resp.status_code == 200 and resp.json()["authenticated"] is True


def _v1_evidence():
    ev = _evidence()
    ev.pop("measurement_alg")
    ev["protocol_version"] = "1.0"
    ev["firmware_measurement"] = calculate_sha256(APPROVED_DEMO_FIRMWARE)
    return ev


@pytest.mark.parametrize("label,make", [
    ("auth_v1_evidence", _v1_evidence),
    ("sha256_measurement", lambda: _evidence(firmware_measurement=LEGACY_DEMO_FIRMWARE_HASH_SHA256)),
    ("measurement_alg_sha256", lambda: _evidence(measurement_alg="SHA-256")),
    ("missing_measurement_alg", lambda: {k: v for k, v in _evidence().items() if k != "measurement_alg"}),
    ("missing_protocol_version", lambda: {k: v for k, v in _evidence().items() if k != "protocol_version"}),
    ("uppercase_signature", lambda: (lambda e: {**e, "signature": e["signature"].upper()})(_evidence())),
    ("uppercase_measurement", lambda: _evidence(firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH.upper())),
    ("float_timestamp", lambda: (lambda e: {**e, "timestamp": float(e["timestamp"])})(_evidence())),
    ("string_timestamp", lambda: (lambda e: {**e, "timestamp": str(e["timestamp"])})(_evidence())),
    ("bool_timestamp", lambda: _evidence(timestamp=True)),
])
def test_item11_non_v2_evidence_rejected_with_422(label, make):
    assert client.post(VERIFY, json=make()).status_code == 422


def test_item11_registration_requires_sha384_policy():
    _, pub = get_demo_device_keys()
    body = {"device_id": "REG-SHA-TEST", "name": "x", "public_key_hex": public_key_to_hex(pub),
            "hardware_type": "SIMULATED"}
    assert client.post("/api/devices/register", headers=ADMIN,
                       json={**body, "expected_firmware_hash": "a" * 64}).status_code == 422
    ok = client.post("/api/devices/register", headers=ADMIN, json={**body, "expected_firmware_hash": "a" * 96})
    assert ok.status_code == 200 and ok.json()["expected_measurement_alg"] == "SHA-384"


# ------------------------------------------------------------- timestamp drift

def test_item11_drift_window_boundaries():
    now = 1_800_000_000
    d = AUTH_TIMESTAMP_MAX_DRIFT_SECONDS
    assert d == 30
    assert timestamp_within_window(now - d, now) and timestamp_within_window(now + d, now)
    assert not timestamp_within_window(now - d - 1, now)
    assert not timestamp_within_window(now + d + 1, now)


@pytest.mark.parametrize("offset", [-120, +120])
def test_item11_stale_or_future_evidence_rejected_and_logged(offset):
    ev = _evidence(ts=int(time.time()) + offset)
    resp = client.post(VERIFY, json=ev)
    assert resp.status_code == 401
    assert resp.json()["reason_code"] == "ERR_TIMESTAMP_OUT_OF_RANGE"
    event = next(e for e in client.get("/api/security/events", params={"limit": 20}, headers=ADMIN).json()
                 if e["event_type"] == "VERIFY_FAILED_TIMESTAMP")
    assert event["reason_code"] == "ERR_TIMESTAMP_OUT_OF_RANGE"
    assert abs(event["details"]["drift_seconds"] - offset) <= 2

    # The nonce was consumed: retrying it with a corrected timestamp is a replay.
    retry_ts = int(time.time())
    retry = {**ev, "timestamp": retry_ts,
             "signature": sign_evidence(get_demo_device_keys()[0], DEMO_DEVICE_ID, ev["nonce"],
                                        APPROVED_DEMO_FIRMWARE_HASH, PROTOCOL_VERSION, retry_ts)}
    assert client.post(VERIFY, json=retry).json()["reason_code"] == "ERR_NONCE_REPLAYED"


def test_item11_drift_check_uses_signed_timestamp_only():
    # A forged signature with a bad timestamp is reported as a signature failure:
    # the timestamp is only judged once the device is known to have signed it.
    ev = _evidence(ts=int(time.time()) - 500)
    ev["signature"] = ("00" if ev["signature"][:2] != "00" else "ff") + ev["signature"][2:]
    assert client.post(VERIFY, json=ev).json()["reason_code"] == "ERR_INVALID_SIGNATURE"


# ------------------------------------------------------------- migration

def _legacy_registry(tmp_path, device_id=DEMO_DEVICE_ID, fw=LEGACY_DEMO_FIRMWARE_HASH_SHA256):
    reg = DeviceRegistry(db_path=tmp_path / "legacy.db")
    _, pub = get_demo_device_keys()
    reg.register_device(device_id, "legacy", public_key_to_hex(pub), fw)
    return reg


def test_item11_migration_updates_only_matching_demo_row(tmp_path):
    reg = _legacy_registry(tmp_path)
    reg.register_device("OTHER-LEGACY", "other", "0" * 64, LEGACY_DEMO_FIRMWARE_HASH_SHA256)
    assert migrate_demo_device_to_sha384(reg) is True
    assert reg.get_device(DEMO_DEVICE_ID)["expected_firmware_hash"] == APPROVED_DEMO_FIRMWARE_HASH
    assert reg.get_device("OTHER-LEGACY")["expected_firmware_hash"] == LEGACY_DEMO_FIRMWARE_HASH_SHA256
    assert migrate_demo_device_to_sha384(reg) is False  # idempotent


def test_item11_migration_leaves_non_default_demo_hash_alone(tmp_path):
    reg = _legacy_registry(tmp_path, fw="b" * 64)
    assert migrate_demo_device_to_sha384(reg) is False
    assert reg.get_device(DEMO_DEVICE_ID)["expected_firmware_hash"] == "b" * 64


def test_item11_startup_migrates_demo_device_and_logs_it():
    with sqlite3.connect(settings.db_path) as conn:
        conn.execute("UPDATE devices SET expected_firmware_hash = ? WHERE device_id = ?",
                     (LEGACY_DEMO_FIRMWARE_HASH_SHA256, DEMO_DEVICE_ID))
    before = next(d for d in client.get("/api/devices").json() if d["device_id"] == DEMO_DEVICE_ID)
    assert before["expected_measurement_alg"] == "SHA-256 (legacy)"

    with TestClient(app):  # runs the startup lifespan
        pass

    after = next(d for d in client.get("/api/devices").json() if d["device_id"] == DEMO_DEVICE_ID)
    assert after["expected_firmware_hash"] == APPROVED_DEMO_FIRMWARE_HASH
    assert after["expected_measurement_alg"] == "SHA-384"
    events = client.get("/api/security/events", params={"limit": 20}, headers=ADMIN).json()
    assert any(e["reason_code"] == "MEASUREMENT_ALG_MIGRATED" for e in events)
    assert device_registry.get_device(DEMO_DEVICE_ID)["expected_firmware_hash"] == APPROVED_DEMO_FIRMWARE_HASH


def test_item11_simulator_sends_auth_v2_evidence():
    body = client.post("/api/simulator/execute", params={"scenario": "honest_auth"}, headers=ADMIN).json()
    ev = body["evidence_submitted"]
    assert ev["protocol_version"] == "AUTH_V2" and ev["measurement_alg"] == "SHA-384"
    assert len(ev["firmware_measurement"]) == 96 and ev["signature"] == ev["signature"].lower()
    assert body["verification_result"]["authenticated"] is True
