"""SENSOR_V2 signed telemetry (audit item 12).

- docs/PROTOCOL.md telemetry test vectors are checked against the server code.
- Readings must be Ed25519-signed, bound to the session's public session_id, within
  +/-30 s, with integer centi-degrees and a strictly increasing per-session seq.
- Replays and out-of-order readings get distinct reason codes and are logged.
"""

import hashlib
import json
import sqlite3
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.crypto import (
    canonicalize_telemetry, sign_telemetry, verify_telemetry_signature, public_key_to_hex,
    TELEMETRY_PROTOCOL_VERSION, SEQ_MAX,
)
from app.device_registry import DEMO_DEVICE_SEED_BYTES
from app.sensor_service import SensorService, sensor_service
from telemetry_helpers import DEV, login, signed_reading, post_reading

client = TestClient(app)
ADMIN = {"X-Admin-API-Key": settings.admin_api_key}
DOC = Path(__file__).resolve().parent.parent.parent / "docs" / "PROTOCOL.md"


def _vector(tag):
    text = DOC.read_text(encoding="utf-8")
    block = text.split(f"```{tag}\n", 1)[1].split("\n```", 1)[0]
    return dict(line.split(": ", 1) for line in block.splitlines())


def _events(limit=30):
    return client.get("/api/security/events", params={"limit": limit}, headers=ADMIN).json()


def _latest(event_type):
    return next(e for e in _events() if e["event_type"] == event_type)


# ------------------------------------------------------------- test vectors

@pytest.mark.parametrize("tag", ["testvector-telemetry-a", "testvector-telemetry-b"])
def test_item12_doc_test_vectors_match_implementation(tag):
    v = _vector(tag)
    seed = bytes.fromhex(v["seed_hex"])
    assert seed == DEMO_DEVICE_SEED_BYTES
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(seed)
    assert public_key_to_hex(priv.public_key()) == v["public_key_hex"]
    args = (v["device_id"], v["session_id"], int(v["seq"]), int(v["timestamp"]), int(v["temperature_centi_c"]))
    msg = canonicalize_telemetry(*args)
    assert msg == v["message"].encode("ascii")
    assert len(msg) == int(v["message_len"])
    assert hashlib.sha256(msg).hexdigest() == v["message_sha256"]
    assert sign_telemetry(priv, *args) == v["signature"]  # Ed25519 is deterministic
    assert verify_telemetry_signature(v["public_key_hex"], *args, v["signature"])
    # Byte-identical to sorted, compact JSON of the same integers/strings.
    assert msg == json.dumps({"device_id": args[0], "protocol_version": "SENSOR_V2", "seq": args[2],
                              "session_id": args[1], "temperature_centi_c": args[4], "timestamp": args[3]},
                             sort_keys=True, separators=(",", ":")).encode("ascii")


@pytest.mark.parametrize("dev,seq,temp,ts", [("abc", 1, 0, 7), ("X" * 64, SEQ_MAX, -5000, 99999999999),
                                             ("SIM-DEV-ZED-001", 42, 15000, 1767225630)])
def test_item12_message_length_formula(dev, seq, temp, ts):
    msg = canonicalize_telemetry(dev, "a" * 32, seq, ts, temp)
    assert len(msg) == 138 + len(dev) + len(str(seq)) + len(str(temp)) + len(str(ts))


@pytest.mark.parametrize("kwargs", [
    {"temperature_centi_c": 25.08}, {"temperature_centi_c": True}, {"seq": 0}, {"seq": SEQ_MAX + 1},
    {"seq": "1"}, {"timestamp": 1767225630.0}, {"session_id": "A" * 32}, {"session_id": "a" * 31},
    {"protocol_version": "SENSOR_V1"}, {"device_id": 'x"y'},
])
def test_item12_canonicalize_rejects_non_conforming_input(kwargs):
    args = dict(device_id=DEV, session_id="a" * 32, seq=1, timestamp=1767225630, temperature_centi_c=2508)
    args.update(kwargs)
    with pytest.raises(ValueError):
        canonicalize_telemetry(**args)


# ------------------------------------------------------------- endpoint behaviour

def test_item12_login_returns_public_session_id_unrelated_to_token():
    token, session_id = login(client)
    assert len(session_id) == 32 and session_id == session_id.lower()
    assert session_id not in token and token[6:18] not in session_id


def test_item12_signed_reading_accepted_and_stored_with_seq():
    token, sid = login(client)
    resp = post_reading(client, token, signed_reading(sid, 1, 2508))
    assert resp.status_code == 200
    body = resp.json()
    assert body["temperature_centi_c"] == 2508 and body["temperature_celsius"] == 25.08
    assert body["seq"] == 1 and body["session_id"] == sid
    listed = next(r for r in client.get("/api/sensor/readings", params={"limit": 50}).json() if r["id"] == body["id"])
    assert listed["seq"] == 1 and listed["temperature_centi_c"] == 2508 and listed["session_id"] == sid


def test_item12_sequence_rules_replay_and_out_of_order():
    token, sid = login(client)
    assert post_reading(client, token, signed_reading(sid, 1)).status_code == 200
    second = signed_reading(sid, 2)
    assert post_reading(client, token, second).status_code == 200

    replay = post_reading(client, token, second)  # identical bytes again
    assert replay.status_code == 409 and "ERR_SEQUENCE_REPLAYED" in replay.json()["detail"]
    ev = _latest("TELEMETRY_REJECTED_REPLAY")
    assert ev["reason_code"] == "ERR_SEQUENCE_REPLAYED" and ev["details"]["seq"] == 2
    assert token not in json.dumps(ev)

    old = post_reading(client, token, signed_reading(sid, 1))  # an earlier, already used seq
    assert old.status_code == 409 and "ERR_SEQUENCE_REPLAYED" in old.json()["detail"]

    assert post_reading(client, token, signed_reading(sid, 5)).status_code == 200  # gap allowed
    late = post_reading(client, token, signed_reading(sid, 4))  # never used, but below last
    assert late.status_code == 409 and "ERR_SEQUENCE_OUT_OF_ORDER" in late.json()["detail"]
    assert _latest("TELEMETRY_REJECTED_OUT_OF_ORDER")["details"]["last_seq"] == 5
    assert post_reading(client, token, signed_reading(sid, 6)).status_code == 200


def test_item12_bad_signature_rejected_logged_and_does_not_consume_seq():
    token, sid = login(client)
    body = signed_reading(sid, 1, 2600)
    body["signature"] = ("00" if body["signature"][:2] != "00" else "ff") + body["signature"][2:]
    resp = post_reading(client, token, body)
    assert resp.status_code == 401 and "ERR_INVALID_TELEMETRY_SIGNATURE" in resp.json()["detail"]
    assert _latest("TELEMETRY_REJECTED_SIGNATURE")["details"] == {"session_id": sid, "seq": 1}
    assert post_reading(client, token, signed_reading(sid, 1, 2600)).status_code == 200


def test_item12_tampered_temperature_fails_signature():
    token, sid = login(client)
    body = signed_reading(sid, 1, 2508)
    body["temperature_centi_c"] = 9999  # altered after signing
    assert "ERR_INVALID_TELEMETRY_SIGNATURE" in post_reading(client, token, body).json()["detail"]


def test_item12_reading_bound_to_its_own_session():
    token_a, _sid_a = login(client)
    _token_b, sid_b = login(client)
    resp = post_reading(client, token_a, signed_reading(sid_b, 1))
    assert resp.status_code == 403 and "ERR_SESSION_BINDING_MISMATCH" in resp.json()["detail"]
    assert _latest("TELEMETRY_REJECTED_BINDING")["reason_code"] == "ERR_SESSION_BINDING_MISMATCH"


def test_item12_legacy_session_without_session_id_cannot_submit():
    token, sid = login(client)
    with sqlite3.connect(settings.db_path) as conn:
        conn.execute("UPDATE device_sessions SET session_id = NULL WHERE session_id = ?", (sid,))
    resp = post_reading(client, token, signed_reading(sid, 1))
    assert resp.status_code == 403 and "ERR_SESSION_BINDING_MISMATCH" in resp.json()["detail"]


@pytest.mark.parametrize("offset", [-120, 120])
def test_item12_reading_timestamp_drift_rejected(offset):
    token, sid = login(client)
    resp = post_reading(client, token, signed_reading(sid, 1, ts=int(time.time()) + offset))
    assert resp.status_code == 401 and "ERR_TIMESTAMP_OUT_OF_RANGE" in resp.json()["detail"]
    assert _latest("TELEMETRY_REJECTED_TIMESTAMP")["reason_code"] == "ERR_TIMESTAMP_OUT_OF_RANGE"
    assert post_reading(client, token, signed_reading(sid, 1)).status_code == 200  # seq not consumed


def _valid_body():
    _token, sid = login(client)
    return signed_reading(sid, 1, 2508)


@pytest.mark.parametrize("label,mutate", [
    ("old_unsigned_format", lambda b: {"device_id": DEV, "temperature_celsius": 25.08}),
    ("float_temperature", lambda b: {**b, "temperature_centi_c": 25.08}),
    ("temperature_above_range", lambda b: {**b, "temperature_centi_c": 15001}),
    ("temperature_below_range", lambda b: {**b, "temperature_centi_c": -5001}),
    ("seq_zero", lambda b: {**b, "seq": 0}),
    ("seq_string", lambda b: {**b, "seq": "1"}),
    ("seq_too_large", lambda b: {**b, "seq": SEQ_MAX + 1}),
    ("float_timestamp", lambda b: {**b, "timestamp": float(b["timestamp"])}),
    ("uppercase_signature", lambda b: {**b, "signature": b["signature"].upper()}),
    ("uppercase_session_id", lambda b: {**b, "session_id": b["session_id"].upper()}),
    ("wrong_version", lambda b: {**b, "protocol_version": "SENSOR_V1"}),
    ("pressure_field_present", lambda b: {**b, "pressure_pa": 101325}),
])
def test_item12_malformed_readings_rejected_with_422(label, mutate):
    body = mutate(_valid_body())
    resp = client.post("/api/sensor/readings", json=body, headers={"X-Device-Session-Token": "x" * 20})
    if label == "pressure_field_present":
        # Unknown fields are ignored by the schema and never signed; the reading is then
        # judged on its signed fields only (here: the bogus token is not a session).
        assert resp.status_code == 401
    else:
        assert resp.status_code == 422


def test_item12_concurrent_duplicates_accept_exactly_one():
    # Calls the ingestion service directly from 8 threads (one shared TestClient is not
    # safe to drive from many threads); this exercises the atomic last_seq update itself.
    token, sid = login(client)
    body = signed_reading(sid, 1, 2222)
    fields = {k: v for k, v in body.items() if k != "protocol_version"}
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: sensor_service.submit_signed_reading(session_token=token, **fields),
                                range(8)))
    reasons = [r[1] for r in results]
    assert reasons.count("SUCCESS") == 1 and reasons.count("ERR_SEQUENCE_REPLAYED") == 7


def test_item12_simulator_replay_and_bad_signature_scenarios():
    local = TestClient(app, client=("127.0.0.1", 50000))
    rep = local.post("/api/simulator/execute", params={"scenario": "replayed_reading"}).json()
    assert rep["first_submission"]["status"] == "ACCEPTED"
    assert rep["status"] == "REJECTED" and rep["reason_code"] == "ERR_SEQUENCE_REPLAYED"
    bad = local.post("/api/simulator/execute", params={"scenario": "bad_telemetry_signature"}).json()
    assert bad["status"] == "REJECTED" and bad["reason_code"] == "ERR_INVALID_TELEMETRY_SIGNATURE"
    assert bad["telemetry"]["protocol_version"] == TELEMETRY_PROTOCOL_VERSION
    types = {e["event_type"] for e in _events(40)}
    assert {"TELEMETRY_REJECTED_REPLAY", "TELEMETRY_REJECTED_SIGNATURE"} <= types


def test_item12_schema_migration_adds_columns_and_keeps_rows(tmp_path):
    db = tmp_path / "old.db"
    with sqlite3.connect(db) as conn:  # pre-item-12 schema
        conn.execute("CREATE TABLE device_sessions (token_hash TEXT PRIMARY KEY, token_prefix TEXT NOT NULL, "
                     "device_id TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, "
                     "is_revoked INTEGER NOT NULL DEFAULT 0, revoked_at REAL)")
        conn.execute("CREATE TABLE sensor_readings (id TEXT PRIMARY KEY, device_id TEXT NOT NULL, "
                     "temperature_celsius REAL NOT NULL, timestamp REAL NOT NULL, timestamp_iso TEXT NOT NULL, "
                     "authenticated_session_id TEXT NOT NULL, is_simulated INTEGER NOT NULL DEFAULT 1, "
                     "integrity_verified INTEGER NOT NULL DEFAULT 1)")
        conn.execute("INSERT INTO sensor_readings VALUES ('old-1', ?, 24.5, 1.0, 'x', 'dauth_AAAAAA...', 1, 1)", (DEV,))
        conn.execute("INSERT INTO device_sessions VALUES ('h', 'dauth_AAAAAA...', ?, 1.0, 2.0, 0, NULL)", (DEV,))
    svc = SensorService(db_path=db)
    with sqlite3.connect(db) as conn:
        cols_s = {r[1] for r in conn.execute("PRAGMA table_info(device_sessions)")}
        cols_r = {r[1] for r in conn.execute("PRAGMA table_info(sensor_readings)")}
        assert {"session_id", "last_seq"} <= cols_s
        assert {"temperature_centi_c", "seq", "session_id"} <= cols_r
        assert conn.execute("SELECT last_seq, session_id FROM device_sessions").fetchone() == (0, None)
    old = svc.get_readings()[0]
    assert old["id"] == "old-1" and old["temperature_celsius"] == 24.5 and old["seq"] is None
    SensorService(db_path=db)  # second start is a no-op
