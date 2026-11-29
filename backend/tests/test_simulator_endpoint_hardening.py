"""Regression tests for /api/simulator/execute hardening (audit item 3 / S2).

- Without an admin key, only loopback clients may drive the simulator (outside production).
- No scenario response may contain a usable session bearer token.
- The simulated device keeps its session server-side and reuses it for sensor submissions.
"""

import re

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings

SIM = "/api/simulator/execute"
LOCAL = TestClient(app, client=("127.0.0.1", 50000))
REMOTE = TestClient(app, client=("192.168.1.50", 50000))
FULL_TOKEN = re.compile(r"dauth_[A-Za-z0-9_\-]{13,}")

ALL_SCENARIOS = [
    "honest_auth", "tamper_sig", "tamper_firmware", "replay_nonce",
    "honest_sensor", "unauthorized_sensor", "spoofed_sensor",
]


def test_item3_remote_client_without_admin_key_is_rejected():
    resp = REMOTE.post(SIM, params={"scenario": "honest_auth"})
    assert resp.status_code == 403
    assert "loopback" in resp.json()["detail"]


def test_item3_remote_client_with_admin_key_is_allowed():
    resp = REMOTE.post(SIM, params={"scenario": "honest_auth"},
                       headers={"X-Admin-API-Key": settings.admin_api_key})
    assert resp.status_code == 200


def test_item3_remote_client_with_wrong_admin_key_is_rejected():
    resp = REMOTE.post(SIM, params={"scenario": "honest_auth"},
                       headers={"X-Admin-API-Key": "wrong-key"})
    assert resp.status_code == 403


@pytest.mark.parametrize("scenario", ALL_SCENARIOS)
def test_item3_no_scenario_response_contains_full_session_token(scenario):
    resp = LOCAL.post(SIM, params={"scenario": scenario})
    assert resp.status_code == 200
    assert not FULL_TOKEN.search(resp.text), f"full session token leaked by {scenario}"


def test_item3_honest_auth_returns_prefix_only():
    body = LOCAL.post(SIM, params={"scenario": "honest_auth"}).json()
    vr = body["verification_result"]
    assert vr["authenticated"] is True
    assert vr["session_token"] is None
    assert re.fullmatch(r"dauth_.{6}\.\.\.", vr["session_token_prefix"])


def test_item3_honest_sensor_reuses_held_session_and_uses_given_temperature():
    auth = LOCAL.post(SIM, params={"scenario": "honest_auth"}).json()
    prefix = auth["verification_result"]["session_token_prefix"]

    resp = LOCAL.post(SIM, params={"scenario": "honest_sensor", "temperature_celsius": 27.3})
    body = resp.json()
    assert resp.status_code == 200
    assert body["status"] == "ACCEPTED"
    assert body["reauthenticated"] is False
    assert body["session_token_prefix"] == prefix
    assert body["reading"]["temperature_celsius"] == 27.3


def test_item3_temperature_out_of_range_rejected():
    resp = LOCAL.post(SIM, params={"scenario": "honest_sensor", "temperature_celsius": 500})
    assert resp.status_code == 422
