"""Register the real ZedBoard as a ZEDBOARD_PROTOTYPE device.

Nothing device-specific is hard-coded: the device id, public key and expected SHA-384
firmware measurement are read from a JSON file (see zedboard_device.example.json).
The admin key is read from the ADMIN_API_KEY environment variable and never printed.

    python -m gateway.register_zedboard --device-file zedboard_device.json --dry-run
    python -m gateway.register_zedboard --device-file zedboard_device.json --backend http://127.0.0.1:8000
"""

import argparse
import json
import os
import re
import sys
from pathlib import Path

import httpx

HARDWARE_TYPE = "ZEDBOARD_PROTOTYPE"
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,64}$")
_PUB_RE = re.compile(r"^[0-9a-f]{64}$")
_SHA384_RE = re.compile(r"^[0-9a-f]{96}$")


class RegistrationError(Exception):
    pass


def load_device_file(path) -> dict:
    """Read and validate the device file. Values must already be lowercase hex."""
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RegistrationError(f"cannot read device file: {exc}") from exc
    if not isinstance(data, dict):
        raise RegistrationError("device file must contain one JSON object")
    problems = []
    device_id = data.get("device_id")
    if not isinstance(device_id, str) or not _ID_RE.fullmatch(device_id):
        problems.append("device_id must be 3-64 chars of [A-Za-z0-9_-]")
    name = data.get("name")
    if not isinstance(name, str) or not 1 <= len(name) <= 128:
        problems.append("name must be 1-128 characters")
    pub = data.get("public_key_hex")
    if not isinstance(pub, str) or not _PUB_RE.fullmatch(pub):
        problems.append("public_key_hex must be 64 lowercase hex chars (raw Ed25519 public key)")
    fw = data.get("expected_firmware_sha384")
    if not isinstance(fw, str) or not _SHA384_RE.fullmatch(fw):
        problems.append("expected_firmware_sha384 must be 96 lowercase hex chars (SHA-384)")
    if problems:
        raise RegistrationError("invalid device file: " + "; ".join(problems))
    return {"device_id": device_id, "name": name, "public_key_hex": pub,
            "expected_firmware_hash": fw, "hardware_type": HARDWARE_TYPE}


def register(http: httpx.Client, base_url: str, device_file, admin_key: str,
             replace: bool = False, dry_run: bool = False) -> dict:
    payload = load_device_file(device_file)
    base = base_url.rstrip("/")
    existing = [d for d in http.get(base + "/api/devices").json() if d["device_id"] == payload["device_id"]]
    if existing and not replace:
        raise RegistrationError(
            f"device {payload['device_id']} is already registered "
            f"({existing[0]['hardware_type']}); pass --replace to overwrite it")
    if dry_run:
        return {"dry_run": True, "would_register": payload, "replaces_existing": bool(existing)}
    if not admin_key:
        raise RegistrationError("ADMIN_API_KEY is not set in the environment")
    resp = http.post(base + "/api/devices/register", json=payload, headers={"X-Admin-API-Key": admin_key})
    if resp.status_code != 200:
        raise RegistrationError(f"server rejected registration: HTTP {resp.status_code} {resp.text[:200]}")
    return resp.json()


def main() -> int:  # pragma: no cover
    ap = argparse.ArgumentParser(description="Register the ZedBoard (ZEDBOARD_PROTOTYPE) from a device file.")
    ap.add_argument("--device-file", required=True)
    ap.add_argument("--backend", default="http://127.0.0.1:8000")
    ap.add_argument("--replace", action="store_true", help="overwrite an existing registration")
    ap.add_argument("--dry-run", action="store_true", help="validate and show what would be sent")
    args = ap.parse_args()
    try:
        with httpx.Client(timeout=10) as http:
            result = register(http, args.backend, args.device_file, os.environ.get("ADMIN_API_KEY", ""),
                              replace=args.replace, dry_run=args.dry_run)
    except RegistrationError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
