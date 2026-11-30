"""Dashboard demo scenarios (audit item 10).

- expired_session: a reading sent with an expired session is rejected through the
  normal ingestion path and logged; the expiry is simulated by moving only the
  simulator's own fresh session into the past (no TTL change, no token exposure).
- Scenario responses carry the real nonce/evidence so the dashboard can show each step.
"""

import re

from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.device_registry import APPROVED_DEMO_FIRMWARE_HASH

SIM = "/api/simulator/execute"
LOCAL = TestClient(app, client=("127.0.0.1", 50000))
REMOTE = TestClient(app, client=("192.168.1.50", 50000))
ADMIN = {"X-Admin-API-Key": settings.admin_api_key}
FULL_TOKEN = re.compile(r"dauth_[A-Za-z0-9_\-]{13,}")


def _events(limit=50):
    return LOCAL.get("/api/security/events", params={"limit": limit}, headers=ADMIN).json()


def test_item10_expired_session_reading_is_rejected_and_logged():
    resp = LOCAL.post(SIM, params={"scenario": "expired_session"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "REJECTED"
    assert body["reason_code"] == "ERR_SESSION_EXPIRED"
    assert body["reading"] is None
    assert body["simulated_expiry"] is True
    assert body["verification_result"]["authenticated"] is True  # auth itself succeeded
    assert body["verification_result"]["is_simulated"] is True

    prefix = body["session_token_prefix"]
    events = _events()
    rejected = [e for e in events if e["event_type"] == "SENSOR_UNAUTHORIZED"
                and e["reason_code"] == "ERR_SESSION_EXPIRED"]
    assert rejected and rejected[0]["details"]["session_token_prefix"] == prefix
    forced = [e for e in events if e["event_type"] == "SIMULATOR_SESSION_FORCED_EXPIRY"]
    assert forced and forced[0]["details"]["session_prefix"] == prefix


def test_item10_expired_session_never_exposes_a_full_token():
    resp = LOCAL.post(SIM, params={"scenario": "expired_session"})
    assert not FULL_TOKEN.search(resp.text)
    assert resp.json()["verification_result"]["session_token"] is None


def test_item10_expired_session_does_not_affect_held_session():
    held = LOCAL.post(SIM, params={"scenario": "honest_auth"}).json()
    held_prefix = held["verification_result"]["session_token_prefix"]
    expired = LOCAL.post(SIM, params={"scenario": "expired_session"}).json()
    assert expired["session_token_prefix"] != held_prefix

    after = LOCAL.post(SIM, params={"scenario": "honest_sensor", "temperature_celsius": 22.2}).json()
    assert after["status"] == "ACCEPTED"
    assert after["reauthenticated"] is False
    assert after["session_token_prefix"] == held_prefix


def test_item10_expired_session_still_behind_simulator_gate():
    assert REMOTE.post(SIM, params={"scenario": "expired_session"}).status_code == 403


def test_item10_replay_scenario_returns_real_nonce_and_evidence():
    body = LOCAL.post(SIM, params={"scenario": "replay_nonce"}).json()
    assert re.fullmatch(r"[0-9a-f]{64}", body["challenge_nonce"])
    ev = body["evidence_submitted"]
    assert ev["nonce"] == body["challenge_nonce"]
    assert re.fullmatch(r"[0-9a-fA-F]{128}", ev["signature"])
    assert ev["firmware_measurement"] == APPROVED_DEMO_FIRMWARE_HASH
    assert body["replay_attempt"]["reason_code"] == "ERR_NONCE_REPLAYED"


def test_item10_auth_scenarios_return_evidence_for_the_live_strip():
    for scenario in ("honest_auth", "tamper_sig", "tamper_firmware"):
        body = LOCAL.post(SIM, params={"scenario": scenario}).json()
        assert body["evidence_submitted"]["nonce"] == body["challenge_nonce"]
        assert isinstance(body["evidence_submitted"]["timestamp"], int)
        assert "reason_code" in body["verification_result"]
