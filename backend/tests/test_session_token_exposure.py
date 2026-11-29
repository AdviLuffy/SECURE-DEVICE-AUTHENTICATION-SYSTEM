"""Regression tests: raw session tokens must never be persisted in or returned by sensor readings.

Covers audit item 1 (S1): a bearer token scraped from the readings API must not be usable.
"""

import sqlite3

from fastapi.testclient import TestClient

from app.main import app
from app.sensor_service import SensorService
from test_sensor_access import authenticate_demo_device  # tests/ is on sys.path (pytest prepend mode)

client = TestClient(app)
DEVICE_ID = "SIM-DEV-ZED-001"


def test_item1_submit_response_does_not_echo_raw_token():
    token = authenticate_demo_device()
    resp = client.post(
        "/api/sensor/readings",
        json={"device_id": DEVICE_ID, "temperature_celsius": 23.4},
        headers={"X-Device-Session-Token": token},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert token not in resp.text
    assert body["authenticated_session_id"] == token[:12] + "..."


def test_item1_readings_list_never_contains_usable_token():
    token = authenticate_demo_device()
    submit = client.post(
        "/api/sensor/readings",
        json={"device_id": DEVICE_ID, "temperature_celsius": 24.1},
        headers={"X-Device-Session-Token": token},
    )
    assert submit.status_code == 200
    reading_id = submit.json()["id"]

    listing = client.get("/api/sensor/readings", params={"limit": 200})
    assert listing.status_code == 200
    assert token not in listing.text
    row = next(r for r in listing.json() if r["id"] == reading_id)
    assert len(row["authenticated_session_id"]) <= 15

    # Whatever the listing exposes must not work as a credential.
    scraped = row["authenticated_session_id"]
    forged = client.post(
        "/api/sensor/readings",
        json={"device_id": DEVICE_ID, "temperature_celsius": 99.9},
        headers={"X-Device-Session-Token": scraped},
    )
    assert forged.status_code == 401


def test_item1_startup_migration_scrubs_legacy_raw_tokens(tmp_path):
    db = tmp_path / "legacy.db"
    SensorService(db_path=db)  # create schema
    raw = "dauth_" + "A" * 43
    with sqlite3.connect(db) as conn:
        conn.execute(
            "INSERT INTO sensor_readings (id, device_id, temperature_celsius, timestamp, timestamp_iso,"
            " authenticated_session_id, is_simulated, integrity_verified) VALUES (?,?,?,?,?,?,1,1)",
            ("legacy-1", DEVICE_ID, 20.0, 1.0, "1970-01-01T00:00:01+00:00", raw),
        )
        conn.execute(
            "INSERT INTO sensor_readings (id, device_id, temperature_celsius, timestamp, timestamp_iso,"
            " authenticated_session_id, is_simulated, integrity_verified) VALUES (?,?,?,?,?,?,1,1)",
            ("already-prefix", DEVICE_ID, 20.0, 2.0, "1970-01-01T00:00:02+00:00", "dauth_AAAAAA..."),
        )

    SensorService(db_path=db)  # restart -> migration runs

    with sqlite3.connect(db) as conn:
        rows = dict(conn.execute("SELECT id, authenticated_session_id FROM sensor_readings").fetchall())
    assert rows["legacy-1"] == raw[:12] + "..."
    assert rows["already-prefix"] == "dauth_AAAAAA..."
