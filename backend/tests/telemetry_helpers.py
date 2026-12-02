"""Shared helpers for building AUTH_V2 logins and SENSOR_V2 signed readings in tests.
(Not collected by pytest: the module name does not start with test_.)"""

import time

from app.crypto import (
    sign_evidence, sign_telemetry, PROTOCOL_VERSION, MEASUREMENT_ALG, TELEMETRY_PROTOCOL_VERSION,
)
from app.device_registry import get_demo_device_keys, APPROVED_DEMO_FIRMWARE_HASH

DEV = "SIM-DEV-ZED-001"
READINGS = "/api/sensor/readings"


def login(client, device_id=DEV, private_key=None):
    """Normal AUTH_V2 login; returns (session_token, session_id)."""
    priv = private_key or get_demo_device_keys()[0]
    nonce = client.post("/api/authentication/challenge", json={"device_id": device_id}).json()["nonce"]
    ts = int(time.time())
    sig = sign_evidence(priv, device_id, nonce, APPROVED_DEMO_FIRMWARE_HASH, PROTOCOL_VERSION, ts)
    resp = client.post("/api/authentication/verify", json={
        "device_id": device_id, "nonce": nonce, "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "measurement_alg": MEASUREMENT_ALG, "protocol_version": PROTOCOL_VERSION,
        "timestamp": ts, "signature": sig})
    body = resp.json()
    assert resp.status_code == 200 and body["authenticated"], body
    return body["session_token"], body["session_id"]


def signed_reading(session_id, seq, temp_centi=2450, device_id=DEV, ts=None, private_key=None):
    """A SENSOR_V2 request body signed exactly as a device would sign it."""
    priv = private_key or get_demo_device_keys()[0]
    ts = int(time.time()) if ts is None else ts
    return {"device_id": device_id, "protocol_version": TELEMETRY_PROTOCOL_VERSION, "session_id": session_id,
            "seq": seq, "timestamp": ts, "temperature_centi_c": temp_centi,
            "signature": sign_telemetry(priv, device_id, session_id, seq, ts, temp_centi)}


def post_reading(client, token, body):
    headers = {"X-Device-Session-Token": token} if token else {}
    return client.post(READINGS, json=body, headers=headers)
