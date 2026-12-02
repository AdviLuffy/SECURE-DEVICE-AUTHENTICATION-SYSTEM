"""Device Registry for Secure Device Authentication System.

Stores authorized devices, approved firmware hashes, and device public keys.
Enforces admin-only device registration and clearly tags software simulated devices.
"""

import sqlite3
import datetime
from typing import Optional, List, Dict, Any
from pathlib import Path
from app.config import settings
from app.crypto import calculate_sha256, calculate_sha384, public_key_to_hex


class DeviceRegistry:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = str(db_path or settings.db_path)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def _init_db(self):
        with self._get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS devices (
                    device_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    public_key_hex TEXT NOT NULL,
                    expected_firmware_hash TEXT NOT NULL,
                    hardware_type TEXT NOT NULL DEFAULT 'SIMULATED',
                    status TEXT NOT NULL DEFAULT 'REGISTERED',
                    created_at TEXT NOT NULL,
                    last_authenticated_at TEXT
                )
            """)
            conn.commit()

    def get_device(self, device_id: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM devices WHERE device_id = ?",
                (device_id,)
            )
            row = cursor.fetchone()
            if row:
                return dict(row)
        return None

    def list_devices(self) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM devices ORDER BY created_at DESC")
            return [dict(row) for row in cursor.fetchall()]

    def register_device(
        self,
        device_id: str,
        name: str,
        public_key_hex: str,
        expected_firmware_hash: str,
        hardware_type: str = "SIMULATED",
        status: str = "REGISTERED"
    ) -> Dict[str, Any]:
        """Register a new trusted device."""
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute("""
                INSERT OR REPLACE INTO devices (
                    device_id, name, public_key_hex, expected_firmware_hash,
                    hardware_type, status, created_at, last_authenticated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
            """, (
                device_id,
                name,
                public_key_hex.lower(),
                expected_firmware_hash.lower(),
                hardware_type,
                status,
                now_iso
            ))
            conn.commit()
        return self.get_device(device_id)

    def update_last_authenticated(self, device_id: str):
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE devices SET last_authenticated_at = ? WHERE device_id = ?",
                (now_iso, device_id)
            )
            conn.commit()

    def revoke_device(self, device_id: str) -> bool:
        with self._get_connection() as conn:
            cursor = conn.execute(
                "UPDATE devices SET status = 'REVOKED' WHERE device_id = ?",
                (device_id,)
            )
            conn.commit()
            return cursor.rowcount > 0


# Seed standard demo device if not present
APPROVED_DEMO_FIRMWARE = "ZEDBOARD-XC7Z020-BOOTROM-FW-V1.0.0-APPROVED"
# AUTH_V2: firmware measurements are SHA-384 (96 lowercase hex chars).
APPROVED_DEMO_FIRMWARE_HASH = calculate_sha384(APPROVED_DEMO_FIRMWARE)
# The pre-AUTH_V2 (SHA-256) value of the same demo string; used only to recognise
# the old SIM-DEV-ZED-001 record so it can be migrated.
LEGACY_DEMO_FIRMWARE_HASH_SHA256 = calculate_sha256(APPROVED_DEMO_FIRMWARE)
DEMO_DEVICE_ID = "SIM-DEV-ZED-001"


def measurement_alg_of(expected_firmware_hash: str) -> str:
    """Policy algorithm implied by a stored expected hash's length."""
    n = len(expected_firmware_hash or "")
    if n == 96:
        return "SHA-384"
    if n == 64:
        return "SHA-256 (legacy)"
    return "unknown"

# Demo device keypair: derived from standard 32-byte seed for deterministic demo setup
DEMO_DEVICE_SEED_BYTES = bytes.fromhex("3031323334353637383961626364656630313233343536373839616263646566")

def get_demo_device_keys():
    """Returns the simulated device's private and public keys. Device simulator uses this."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    private_key = ed25519.Ed25519PrivateKey.from_private_bytes(DEMO_DEVICE_SEED_BYTES)
    public_key = private_key.public_key()
    return private_key, public_key


def seed_default_device(registry: DeviceRegistry):
    """Seed the baseline simulated ZedBoard device into the registry."""
    _, public_key = get_demo_device_keys()
    public_key_hex = public_key_to_hex(public_key)
    
    device_id = DEMO_DEVICE_ID
    existing = registry.get_device(device_id)
    if not existing:
        registry.register_device(
            device_id=device_id,
            name="Simulated ZedBoard device (server-side simulator)",
            public_key_hex=public_key_hex,
            expected_firmware_hash=APPROVED_DEMO_FIRMWARE_HASH,
            hardware_type="SIMULATED",
            status="REGISTERED"
        )


def migrate_demo_device_to_sha384(registry: DeviceRegistry) -> bool:
    """One-time, targeted AUTH_V2 migration (runs at backend startup).

    Updates ONLY the SIM-DEV-ZED-001 row, and only while its expected hash is still
    exactly the old demo SHA-256 value, to the SHA-384 of the same demo firmware
    string. Idempotent: returns True if a row was changed, False otherwise. No other
    device is touched; legacy SHA-256 records must be re-registered by an admin.
    """
    with registry._get_connection() as conn:
        cursor = conn.execute(
            "UPDATE devices SET expected_firmware_hash = ? "
            "WHERE device_id = ? AND expected_firmware_hash = ?",
            (APPROVED_DEMO_FIRMWARE_HASH, DEMO_DEVICE_ID, LEGACY_DEMO_FIRMWARE_HASH_SHA256),
        )
        conn.commit()
        return cursor.rowcount == 1


device_registry = DeviceRegistry()
seed_default_device(device_registry)
