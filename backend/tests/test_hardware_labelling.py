"""Honest simulated/hardware labelling (audit item 9).

- hardware_type is a validated enum: SIMULATED | ZEDBOARD_PROTOTYPE.
- is_simulated, hardware_notice, hardware labels and health.hardware_status are
  derived from the device's hardware_type, never hard-coded.
- User-facing text (frontend source, README, backend strings) makes none of the
  banned claims.
"""

import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.config import settings
from app.crypto import generate_key_pair, public_key_to_hex, sign_evidence
from app.device_registry import device_registry, APPROVED_DEMO_FIRMWARE_HASH
from telemetry_helpers import signed_reading, post_reading

client = TestClient(app)
ADMIN = {"X-Admin-API-Key": settings.admin_api_key}
REPO = Path(__file__).resolve().parent.parent.parent


def _register(device_id, hardware_type, public_key_hex="0" * 64):
    return client.post("/api/devices/register", headers=ADMIN, json={
        "device_id": device_id, "name": f"{device_id} test", "public_key_hex": public_key_hex,
        "expected_firmware_hash": APPROVED_DEMO_FIRMWARE_HASH, "hardware_type": hardware_type})


def _authenticate(device_id, private_key):
    nonce = client.post("/api/authentication/challenge", json={"device_id": device_id}).json()["nonce"]
    ts = int(time.time())
    sig = sign_evidence(private_key, device_id, nonce, APPROVED_DEMO_FIRMWARE_HASH, "AUTH_V2", ts)
    return client.post("/api/authentication/verify", json={
        "device_id": device_id, "nonce": nonce, "firmware_measurement": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384", "timestamp": ts, "signature": sig})


@pytest.mark.parametrize("bad_type", ["HARDWARE_CALIPTRA", "REAL", "simulated", ""])
def test_item9_hardware_type_must_be_known_enum(bad_type):
    assert _register("BAD-HW-DEV", bad_type).status_code == 422


def test_item9_seeded_device_is_simulated():
    dev = next(d for d in client.get("/api/devices").json() if d["device_id"] == "SIM-DEV-ZED-001")
    assert dev["hardware_type"] == "SIMULATED"
    assert dev["hardware_label"] == "Simulated"
    assert dev["is_simulated"] is True


def test_item9_zedboard_prototype_is_labelled_end_to_end():
    priv, pub = generate_key_pair()
    resp = _register("ZED-PROTO-TEST-1", "ZEDBOARD_PROTOTYPE", public_key_to_hex(pub))
    assert resp.status_code == 200
    body = resp.json()
    assert body["hardware_label"] == "ZedBoard Prototype" and body["is_simulated"] is False

    auth = _authenticate("ZED-PROTO-TEST-1", priv).json()
    assert auth["authenticated"] is True
    assert auth["is_simulated"] is False
    assert auth["hardware_notice"].startswith("ZedBoard prototype")
    assert "Simulated" not in auth["hardware_notice"]

    reading = post_reading(client, auth["session_token"],
                           signed_reading(auth["session_id"], 1, 2150, device_id="ZED-PROTO-TEST-1",
                                          private_key=priv)).json()
    assert reading["is_simulated"] is False
    listed = client.get("/api/sensor/readings", params={"device_id": "ZED-PROTO-TEST-1"}).json()
    assert listed and all(r["is_simulated"] is False for r in listed)


def test_item9_simulated_device_readings_and_results_say_simulated():
    res = client.post("/api/simulator/execute", params={"scenario": "honest_sensor"},
                      headers=ADMIN).json()
    assert res["reading"]["is_simulated"] is True
    auth = client.post("/api/simulator/execute", params={"scenario": "honest_auth"},
                       headers=ADMIN).json()["verification_result"]
    assert auth["is_simulated"] is True and auth["hardware_notice"].startswith("Simulated device")


def test_item9_unknown_device_has_no_hardware_claim():
    body = client.post("/api/authentication/verify", json={
        "device_id": "NO-SUCH-DEVICE-9", "nonce": "a" * 64, "firmware_measurement": "b" * 96,
        "protocol_version": "AUTH_V2", "measurement_alg": "SHA-384", "timestamp": 0, "signature": "c" * 128}).json()
    assert body["reason_code"] == "ERR_UNKNOWN_DEVICE"
    assert body["is_simulated"] is None and body["hardware_notice"] is None


def test_item9_legacy_unrecognised_type_never_claims_real_hardware():
    device_registry.register_device("LEGACY-HW-DEV", "legacy", "0" * 64, "0" * 64,
                                    hardware_type="HARDWARE_CALIPTRA")
    dev = next(d for d in client.get("/api/devices").json() if d["device_id"] == "LEGACY-HW-DEV")
    assert dev["is_simulated"] is True
    assert dev["hardware_label"].startswith("Simulated")


def test_item9_health_status_derived_from_registered_devices():
    health = client.get("/api/health").json()
    devices = client.get("/api/devices").json()
    counts = health["devices_by_hardware_type"]
    assert set(counts) == {"SIMULATED", "ZEDBOARD_PROTOTYPE"}
    assert sum(counts.values()) == len(devices)
    assert counts["ZEDBOARD_PROTOTYPE"] == sum(1 for d in devices if d["hardware_type"] == "ZEDBOARD_PROTOTYPE")
    assert health["hardware_status"] == (
        f'{counts["SIMULATED"]} simulated, {counts["ZEDBOARD_PROTOTYPE"]} ZedBoard prototype device(s) registered')


# ---------------------------------------------------------------- wording rules

BANNED = [
    r"caliptra", r"root of trust", r"\bRoT\b", r"\bDICE\b", r"\bPCRs?\b", r"measured boot",
    r"hardware[- ]rooted", r"hardware[- ]backed", r"hardware[- ]protected", r"non[- ]extractable",
    r"\bTLS\b", r"production[- ]read(y|iness)",
]
# Exact approved phrases that mention a banned word only to deny or qualify it.
ALLOWED = [
    "Caliptra-derived", "not a full Caliptra RoT", "not a hardware-measured boot",
]
USER_FACING = (
    [p for p in (REPO / "frontend" / "src").rglob("*") if p.suffix in (".ts", ".tsx")]
    + [REPO / "frontend" / "index.html", REPO / "README.md"]
    + [p for p in (REPO / "backend" / "app").glob("*.py")]
)


@pytest.mark.parametrize("path", USER_FACING, ids=lambda p: str(p.relative_to(REPO)))
def test_item9_no_banned_claims_in_user_facing_text(path):
    text = path.read_text(encoding="utf-8")
    for phrase in ALLOWED:
        text = text.replace(phrase, "")
    hits = [m.group(0) for pat in BANNED for m in re.finditer(pat, text, flags=re.IGNORECASE)]
    assert not hits, f"{path.relative_to(REPO)}: {sorted(set(hits))}"


def test_item9_protocolspecs_component_removed():
    assert not (REPO / "frontend" / "src" / "components" / "ProtocolSpecs.tsx").exists()
