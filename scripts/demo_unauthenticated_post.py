"""Demo attack: post one well-formed SENSOR_V2 reading with NO session token.

The reading has every field the server expects (docs/PROTOCOL.md section 6) and a valid
Ed25519 signature, but it is signed with a throw-away key generated here (not the
device's key) and no session token is sent. The server must reject it with 401 and log
ERR_MISSING_SESSION_TOKEN; nothing is stored.

The 401 response carries a plain message, so the reason code is read back from the
server's security-event log (GET /api/security/events). If that endpoint needs the admin
key, set ADMIN_API_KEY in the environment; it is sent as a header and never printed.

    python scripts/demo_unauthenticated_post.py --backend http://127.0.0.1:8000
"""

import argparse
import os
import re
import secrets
import sys
import time
from pathlib import Path
from typing import List, Optional

import httpx

# app.crypto has no side effects (no config, no database); only it is imported.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from app.crypto import sign_telemetry, TELEMETRY_PROTOCOL_VERSION  # noqa: E402

READINGS_PATH = "/api/sensor/readings"
EVENTS_PATH = "/api/security/events"
_REASON_RE = re.compile(r"\b(ERR_[A-Z_]+)\b")


def build_reading(device_id: str, temp_centi: int = 2508) -> dict:
    """A schema-valid SENSOR_V2 body, signed with a throw-away key (not the device's)."""
    key = ed25519.Ed25519PrivateKey.generate()
    session_id = secrets.token_hex(16)
    seq, timestamp = 1, int(time.time())
    return {
        "device_id": device_id,
        "protocol_version": TELEMETRY_PROTOCOL_VERSION,
        "session_id": session_id,
        "seq": seq,
        "timestamp": timestamp,
        "temperature_centi_c": temp_centi,
        "signature": sign_telemetry(key, device_id, session_id, seq, timestamp, temp_centi),
    }


def _reason_from_audit_log(http, base_url: str, device_id: str, since: float,
                           admin_key: Optional[str]) -> Optional[str]:
    headers = {"X-Admin-API-Key": admin_key} if admin_key else {}
    try:
        resp = http.get(base_url + EVENTS_PATH, params={"limit": 20}, headers=headers)
    except httpx.HTTPError:
        return None
    if resp.status_code != 200:
        return None
    for event in resp.json():  # newest first
        if (event.get("event_type") == "SENSOR_UNAUTHORIZED" and event.get("device_id") == device_id
                and event.get("timestamp", 0) >= since - 1):
            return event.get("reason_code")
    return None


def post_unauthenticated(http, base_url: str, device_id: str, admin_key: Optional[str] = None) -> dict:
    base_url = base_url.rstrip("/")
    body = build_reading(device_id)
    sent_at = time.time()
    resp = http.post(base_url + READINGS_PATH, json=body)  # deliberately no session token header
    try:
        payload = resp.json()
    except ValueError:
        payload = {}
    detail = str(payload.get("detail", "")) if isinstance(payload, dict) else ""
    reason, source = None, None
    if isinstance(payload, dict) and isinstance(payload.get("reason_code"), str):
        reason, source = payload["reason_code"], "server response"
    elif _REASON_RE.search(detail):
        reason, source = _REASON_RE.search(detail).group(1), "server response"
    else:
        reason = _reason_from_audit_log(http, base_url, device_id, sent_at, admin_key)
        source = "server audit log" if reason else None
    return {"status": resp.status_code, "reason_code": reason, "reason_source": source,
            "detail": detail, "device_id": device_id, "seq": body["seq"]}


def format_result(result: dict) -> List[str]:
    lines = [
        "UNAUTHENTICATED POST: one well-formed SENSOR_V2 reading for %s, no session token"
        % result["device_id"],
        "UNAUTHENTICATED POST: server answered HTTP %s" % result["status"],
    ]
    if result["reason_code"]:
        lines.append("UNAUTHENTICATED POST: reason code %s (from the %s)"
                     % (result["reason_code"], result["reason_source"]))
    else:
        lines.append("UNAUTHENTICATED POST: no reason code available (the security-event log "
                     "needs the admin key: set ADMIN_API_KEY in the environment)")
    if result["detail"]:
        lines.append("UNAUTHENTICATED POST: server message: %s" % result["detail"])
    if result["status"] == 200:
        lines.append("UNAUTHENTICATED POST: UNEXPECTED: the server ACCEPTED the reading")
    return lines


def main() -> int:  # pragma: no cover
    ap = argparse.ArgumentParser(description="Demo: post one SENSOR_V2 reading without a session token.")
    ap.add_argument("--backend", default="http://127.0.0.1:8000")
    ap.add_argument("--device-id", default="SIM-DEV-ZED-001")
    args = ap.parse_args()
    with httpx.Client(timeout=5.0) as http:
        try:
            result = post_unauthenticated(http, args.backend, args.device_id,
                                          admin_key=os.environ.get("ADMIN_API_KEY") or None)
        except httpx.HTTPError as exc:
            print("UNAUTHENTICATED POST: backend not reachable (%s)" % type(exc).__name__)
            return 2
    print("\n".join(format_result(result)))
    return 0 if result["status"] != 200 else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
