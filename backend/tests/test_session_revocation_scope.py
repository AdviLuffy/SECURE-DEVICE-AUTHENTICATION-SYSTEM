"""Regression tests: a non-admin caller may only revoke the session it holds (audit item 2 / S4)."""

from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.sensor_service import sensor_service
from test_sensor_access import authenticate_demo_device  # tests/ is on sys.path (pytest prepend mode)

client = TestClient(app)
REVOKE = "/api/sensor/sessions/revoke"


def test_item2_session_a_cannot_revoke_session_b():
    token_a = authenticate_demo_device()
    token_b = authenticate_demo_device()

    resp = client.post(REVOKE, params={"session_token": token_b}, headers={"X-Device-Session-Token": token_a})
    assert resp.status_code == 403

    # Both sessions remain active.
    assert sensor_service.validate_session(token_b)[0] is True
    assert sensor_service.validate_session(token_a)[0] is True

    # The attempt is recorded in the audit log.
    events = client.get("/api/security/events", params={"limit": 20},
                        headers={"X-Admin-API-Key": settings.admin_api_key}).json()
    assert any(e["reason_code"] == "ERR_REVOCATION_TOKEN_MISMATCH" for e in events)


def test_item2_session_can_revoke_itself():
    token = authenticate_demo_device()
    resp = client.post(REVOKE, params={"session_token": token}, headers={"X-Device-Session-Token": token})
    assert resp.status_code == 200
    assert sensor_service.validate_session(token)[1] == "ERR_SESSION_REVOKED"


def test_item2_admin_can_revoke_any_session():
    token = authenticate_demo_device()
    resp = client.post(REVOKE, params={"session_token": token},
                       headers={"X-Admin-API-Key": settings.admin_api_key})
    assert resp.status_code == 200
    assert sensor_service.validate_session(token)[1] == "ERR_SESSION_REVOKED"
