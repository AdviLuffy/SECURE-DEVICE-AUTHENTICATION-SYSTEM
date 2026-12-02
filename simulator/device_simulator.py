"""Simulated Edge Device for Secure Device Authentication System.

Simulates a Xilinx ZedBoard XC7Z020 edge device running cryptographic firmware.
NOTE: This is purely a software prototype for demonstration and protocol validation.
It does NOT use physical hardware or a hardware Root of Trust (Caliptra).
"""

import sys
from pathlib import Path

# Add backend directory to path
backend_dir = str(Path(__file__).parent.parent / "backend")
if backend_dir not in sys.path:
    sys.path.insert(0, backend_dir)

import time
import argparse
import httpx
from cryptography.hazmat.primitives.asymmetric import ed25519
from app.crypto import (
    generate_key_pair,
    public_key_to_hex,
    sign_evidence,
    calculate_sha384,
    PROTOCOL_VERSION,
    MEASUREMENT_ALG
)
from app.device_registry import (
    get_demo_device_keys,
    APPROVED_DEMO_FIRMWARE,
    APPROVED_DEMO_FIRMWARE_HASH
)


class DeviceSimulator:
    def __init__(
        self,
        device_id: str = "SIM-DEV-ZED-001",
        base_url: str = "http://127.0.0.1:8000",
        use_demo_keys: bool = True
    ):
        self.device_id = device_id
        self.base_url = base_url.rstrip("/")
        self.is_simulated = True

        if use_demo_keys:
            self.private_key, self.public_key = get_demo_device_keys()
        else:
            self.private_key, self.public_key = generate_key_pair()

        self.public_key_hex = public_key_to_hex(self.public_key)
        self.firmware_image = APPROVED_DEMO_FIRMWARE
        self.firmware_measurement = calculate_sha384(self.firmware_image)
        self.active_session_token: str | None = None

    def request_challenge(self) -> dict:
        """Step B: Request single-use authentication challenge from server."""
        url = f"{self.base_url}/api/authentication/challenge"
        response = httpx.post(url, json={"device_id": self.device_id}, timeout=10.0)
        response.raise_for_status()
        return response.json()

    def create_evidence(
        self,
        nonce: str,
        tamper_signature: bool = False,
        tamper_firmware: bool = False,
        custom_firmware_hash: str | None = None
    ) -> dict:
        """Step C: Produce AUTH_V2 evidence signed with the private key (docs/PROTOCOL.md)."""
        now = int(time.time())
        protocol_version = PROTOCOL_VERSION
        
        fw_hash = self.firmware_measurement
        if custom_firmware_hash:
            fw_hash = custom_firmware_hash
        elif tamper_firmware:
            # Modified/tampered firmware hash
            fw_hash = calculate_sha384("MALICIOUS-TAMPERED-FIRMWARE-IMAGE")

        signature_hex = sign_evidence(
            private_key=self.private_key,
            device_id=self.device_id,
            nonce=nonce,
            firmware_measurement=fw_hash,
            protocol_version=protocol_version,
            timestamp=now
        )

        if tamper_signature:
            # Corrupt signature bytes
            sig_list = list(signature_hex)
            sig_list[0] = '0' if sig_list[0] != '0' else '1'
            sig_list[1] = 'f' if sig_list[1] != 'f' else 'e'
            signature_hex = "".join(sig_list)

        return {
            "device_id": self.device_id,
            "nonce": nonce,
            "firmware_measurement": fw_hash,
            "measurement_alg": MEASUREMENT_ALG,
            "protocol_version": protocol_version,
            "timestamp": now,
            "signature": signature_hex
        }

    def authenticate(
        self,
        tamper_signature: bool = False,
        tamper_firmware: bool = False,
        reuse_nonce: str | None = None
    ) -> dict:
        """Execute full authentication workflow against verifier."""
        if reuse_nonce:
            nonce = reuse_nonce
        else:
            challenge = self.request_challenge()
            nonce = challenge["nonce"]

        evidence = self.create_evidence(
            nonce=nonce,
            tamper_signature=tamper_signature,
            tamper_firmware=tamper_firmware
        )

        url = f"{self.base_url}/api/authentication/verify"
        response = httpx.post(url, json=evidence, timeout=10.0)
        data = response.json()

        if response.status_code == 200 and data.get("authenticated"):
            self.active_session_token = data.get("session_token")
        
        return {
            "status_code": response.status_code,
            "result": data,
            "used_nonce": nonce
        }

    def submit_temperature_reading(
        self,
        temperature_celsius: float = 24.5,
        session_token: str | None = None,
        spoof_device_id: str | None = None
    ) -> dict:
        """Step E: Submit temperature reading gated by authenticated session."""
        token = session_token or self.active_session_token
        url = f"{self.base_url}/api/sensor/readings"
        headers = {}
        if token:
            headers["X-Device-Session-Token"] = token

        payload = {
            "device_id": spoof_device_id or self.device_id,
            "temperature_celsius": temperature_celsius,
            "timestamp": time.time()
        }

        response = httpx.post(url, json=payload, headers=headers, timeout=10.0)
        return {
            "status_code": response.status_code,
            "body": response.json() if response.content else {}
        }


def main():
    parser = argparse.ArgumentParser(description="Secure Device Simulator CLI")
    parser.add_argument("--url", default="http://127.0.0.1:8000", help="Backend base URL")
    parser.add_argument("--honest", action="store_true", help="Run valid authentication and sensor submission")
    parser.add_argument("--tamper-signature", action="store_true", help="Simulate forged signature attack")
    parser.add_argument("--tamper-firmware", action="store_true", help="Simulate tampered firmware attack")
    parser.add_argument("--replay-nonce", action="store_true", help="Simulate replay attack with consumed nonce")
    parser.add_argument("--unauthorized-sensor", action="store_true", help="Submit sensor data without session token")
    args = parser.parse_args()

    sim = DeviceSimulator(base_url=args.url)
    print(f"[SIMULATOR] Device: {sim.device_id} (SIMULATED SOFTWARE)")
    print(f"[SIMULATOR] Public Key: {sim.public_key_hex[:16]}...{sim.public_key_hex[-8:]}")
    print(f"[SIMULATOR] Firmware Hash: {sim.firmware_measurement[:16]}...")

    if args.honest:
        print("\n--- Running Honest Authentication Workflow ---")
        auth = sim.authenticate()
        print(f"Status: {auth['status_code']}, Result: {auth['result']}")
        if sim.active_session_token:
            print("\n--- Submitting Authorized Sensor Telemetry ---")
            sensor = sim.submit_temperature_reading(temperature_celsius=26.8)
            print(f"Sensor Status: {sensor['status_code']}, Body: {sensor['body']}")

    elif args.tamper_signature:
        print("\n--- Simulating Forged Digital Signature Attack ---")
        auth = sim.authenticate(tamper_signature=True)
        print(f"Result: {auth['status_code']} -> {auth['result']}")

    elif args.tamper_firmware:
        print("\n--- Simulating Tampered Firmware Attack ---")
        auth = sim.authenticate(tamper_firmware=True)
        print(f"Result: {auth['status_code']} -> {auth['result']}")

    elif args.replay_nonce:
        print("\n--- Simulating Nonce Replay Attack ---")
        first_auth = sim.authenticate()
        print(f"First attempt: {first_auth['status_code']} (used nonce: {first_auth['used_nonce'][:12]}...)")
        print("Replaying same nonce now...")
        replayed = sim.authenticate(reuse_nonce=first_auth['used_nonce'])
        print(f"Replay attempt: {replayed['status_code']} -> {replayed['result']}")

    elif args.unauthorized_sensor:
        print("\n--- Simulating Sensor Data Submission Without Authentication ---")
        sensor = sim.submit_temperature_reading(temperature_celsius=31.2, session_token=None)
        print(f"Sensor Status: {sensor['status_code']} -> {sensor['body']}")

    else:
        print("No scenario specified. Use --honest, --tamper-signature, --tamper-firmware, --replay-nonce, or --unauthorized-sensor")


if __name__ == "__main__":
    main()
