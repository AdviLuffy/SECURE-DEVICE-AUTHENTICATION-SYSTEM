"""Sensor data ingestion and session authorization service.

Strictly gates temperature reading ingestion behind valid, cryptographically authenticated
device sessions. Prevents unauthorized device impersonation and rejected session submissions.
Hashes session tokens before database storage to protect active tokens against database exposure.
"""

import time
import uuid
import sqlite3
import datetime
import secrets
from typing import Optional, List, Dict, Any, Tuple
from pathlib import Path
from app.config import settings
from app.crypto import calculate_sha256
from app.audit_log import audit_logger
from app.device_registry import device_registry
from app import hardware


class SensorService:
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
            # Check if device_sessions exists and needs schema migration
            cursor = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='device_sessions'")
            if cursor.fetchone():
                info_cursor = conn.execute("PRAGMA table_info(device_sessions)")
                cols = [row["name"] for row in info_cursor.fetchall()]
                if "token_hash" not in cols:
                    # Migrate old plaintext session table to hashed session table
                    conn.execute("""
                        CREATE TABLE device_sessions_new (
                            token_hash TEXT PRIMARY KEY,
                            token_prefix TEXT NOT NULL,
                            device_id TEXT NOT NULL,
                            created_at REAL NOT NULL,
                            expires_at REAL NOT NULL,
                            is_revoked INTEGER NOT NULL DEFAULT 0,
                            revoked_at REAL
                        )
                    """)
                    old_sessions = conn.execute("SELECT * FROM device_sessions").fetchall()
                    for row in old_sessions:
                        r_dict = dict(row)
                        old_token = r_dict.get("session_token", "")
                        h = calculate_sha256(old_token) if old_token else str(uuid.uuid4())
                        prefix = old_token[:12] + "..." if len(old_token) >= 12 else old_token
                        conn.execute("""
                            INSERT INTO device_sessions_new (
                                token_hash, token_prefix, device_id, created_at, expires_at, is_revoked, revoked_at
                            ) VALUES (?, ?, ?, ?, ?, ?, ?)
                        """, (h, prefix, r_dict["device_id"], r_dict["created_at"], r_dict["expires_at"], r_dict["is_revoked"], r_dict.get("revoked_at")))
                    conn.execute("DROP TABLE device_sessions")
                    conn.execute("ALTER TABLE device_sessions_new RENAME TO device_sessions")
            else:
                conn.execute("""
                    CREATE TABLE device_sessions (
                        token_hash TEXT PRIMARY KEY,
                        token_prefix TEXT NOT NULL,
                        device_id TEXT NOT NULL,
                        created_at REAL NOT NULL,
                        expires_at REAL NOT NULL,
                        is_revoked INTEGER NOT NULL DEFAULT 0,
                        revoked_at REAL
                    )
                """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS sensor_readings (
                    id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    temperature_celsius REAL NOT NULL,
                    timestamp REAL NOT NULL,
                    timestamp_iso TEXT NOT NULL,
                    authenticated_session_id TEXT NOT NULL,
                    is_simulated INTEGER NOT NULL DEFAULT 1,
                    integrity_verified INTEGER NOT NULL DEFAULT 1
                )
            """)
            # Scrub raw bearer tokens persisted by earlier versions: readings must only
            # reference the non-secret session prefix, never a usable token.
            conn.execute("""
                UPDATE sensor_readings
                SET authenticated_session_id = substr(authenticated_session_id, 1, 12) || '...'
                WHERE authenticated_session_id LIKE 'dauth\\_%' ESCAPE '\\'
                  AND length(authenticated_session_id) > 15
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_sessions_hash ON device_sessions(token_hash)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_readings_time ON sensor_readings(timestamp DESC)
            """)
            conn.commit()

    def create_session(self, device_id: str) -> Dict[str, Any]:
        """Issue a fresh cryptographically random session token for an authenticated device."""
        raw_token = f"dauth_{secrets.token_urlsafe(32)}"
        token_hash = calculate_sha256(raw_token)
        token_prefix = raw_token[:12] + "..."
        now = time.time()
        expires_at = now + settings.session_expiry_seconds

        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO device_sessions (
                    token_hash, token_prefix, device_id, created_at, expires_at, is_revoked
                ) VALUES (?, ?, ?, ?, ?, 0)
            """, (token_hash, token_prefix, device_id, now, expires_at))
            conn.commit()

        return {
            "session_token": raw_token,
            "device_id": device_id,
            "created_at": now,
            "expires_at": expires_at
        }

    def validate_session(self, session_token: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Validate active session token against stored SHA-256 token hash.
        Returns: (is_valid, reason_code, session_data)
        """
        if not session_token:
            return False, "ERR_MISSING_SESSION_TOKEN", None

        token_hash = calculate_sha256(session_token.strip())
        now = time.time()

        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM device_sessions WHERE token_hash = ?",
                (token_hash,)
            )
            row = cursor.fetchone()
            if not row:
                return False, "ERR_SESSION_NOT_FOUND", None

            session = dict(row)
            if session["is_revoked"] == 1:
                return False, "ERR_SESSION_REVOKED", session

            if now > session["expires_at"]:
                return False, "ERR_SESSION_EXPIRED", session

            return True, "SUCCESS", session

    def revoke_session(self, session_token: str) -> bool:
        """Explicitly revoke an active device session."""
        if not session_token:
            return False
        token_hash = calculate_sha256(session_token.strip())
        now = time.time()
        with self._get_connection() as conn:
            cursor = conn.execute("""
                UPDATE device_sessions
                SET is_revoked = 1, revoked_at = ?
                WHERE token_hash = ? AND is_revoked = 0
            """, (now, token_hash))
            conn.commit()
            return cursor.rowcount > 0

    def expire_session_for_test(self, session_token: str):
        """Forcefully expire a session token for testing purposes."""
        token_hash = calculate_sha256(session_token.strip())
        with self._get_connection() as conn:
            conn.execute(
                "UPDATE device_sessions SET expires_at = ? WHERE token_hash = ?",
                (time.time() - 100, token_hash)
            )
            conn.commit()

    def get_active_sessions_count(self) -> int:
        now = time.time()
        with self._get_connection() as conn:
            cursor = conn.execute("""
                SELECT COUNT(*) as count FROM device_sessions
                WHERE is_revoked = 0 AND expires_at > ?
            """, (now,))
            row = cursor.fetchone()
            return row["count"] if row else 0

    def submit_reading(
        self,
        session_token: str,
        device_id: str,
        temperature_celsius: float,
        timestamp: Optional[float] = None
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Validate session authorization and record verified sensor telemetry.
        Gated strictly: device_id in submission must match session device_id.
        """
        if not session_token:
            audit_logger.log_security_event(
                event_type="SENSOR_UNAUTHORIZED",
                severity="CRITICAL",
                device_id=device_id,
                reason_code="ERR_MISSING_SESSION_TOKEN",
                details={"message": "Sensor reading submitted without session token"}
            )
            return False, "ERR_MISSING_SESSION_TOKEN", None

        is_valid, reason, session = self.validate_session(session_token)
        if not is_valid:
            audit_logger.log_security_event(
                event_type="SENSOR_UNAUTHORIZED",
                severity="WARNING",
                device_id=device_id,
                reason_code=reason,
                details={"session_token_prefix": session_token[:12] + "..." if len(session_token) > 12 else session_token}
            )
            return False, reason, None

        # Check device identifier matches session binding
        if session["device_id"] != device_id:
            audit_logger.log_security_event(
                event_type="SENSOR_UNAUTHORIZED",
                severity="CRITICAL",
                device_id=device_id,
                reason_code="ERR_DEVICE_SESSION_MISMATCH",
                details={
                    "claimed_device_id": device_id,
                    "session_bound_device_id": session["device_id"]
                }
            )
            return False, "ERR_DEVICE_SESSION_MISMATCH", None

        # Accept reading. Only the non-secret token prefix is stored/returned as the
        # session reference; the raw bearer token is never persisted or echoed back.
        session_ref = session["token_prefix"]
        # Simulated/real label comes from the registered device's hardware_type.
        device = device_registry.get_device(device_id)
        reading_is_simulated = hardware.is_simulated(device.get("hardware_type") if device else None)
        now = timestamp or time.time()
        now_iso = datetime.datetime.fromtimestamp(now, tz=datetime.timezone.utc).isoformat()
        reading_id = str(uuid.uuid4())
        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO sensor_readings (
                    id, device_id, temperature_celsius, timestamp, timestamp_iso,
                    authenticated_session_id, is_simulated, integrity_verified
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1)
            """, (
                reading_id,
                device_id,
                float(temperature_celsius),
                now,
                now_iso,
                session_ref,
                1 if reading_is_simulated else 0
            ))
            conn.commit()

        audit_logger.log_security_event(
            event_type="SENSOR_RECORDED",
            severity="INFO",
            device_id=device_id,
            reason_code="READING_ACCEPTED",
            details={"temperature_celsius": temperature_celsius, "reading_id": reading_id}
        )

        reading = {
            "id": reading_id,
            "device_id": device_id,
            "temperature_celsius": float(temperature_celsius),
            "timestamp": now,
            "timestamp_iso": now_iso,
            "authenticated_session_id": session_ref,
            "is_simulated": reading_is_simulated,
            "integrity_verified": True
        }
        return True, "SUCCESS", reading

    def get_readings(self, limit: int = 50, device_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            if device_id:
                cursor = conn.execute(
                    "SELECT * FROM sensor_readings WHERE device_id = ? ORDER BY timestamp DESC LIMIT ?",
                    (device_id, limit)
                )
            else:
                cursor = conn.execute(
                    "SELECT * FROM sensor_readings ORDER BY timestamp DESC LIMIT ?",
                    (limit,)
                )
            rows = cursor.fetchall()
            readings = []
            for row in rows:
                item = dict(row)
                item["is_simulated"] = bool(item["is_simulated"])
                item["integrity_verified"] = bool(item["integrity_verified"])
                readings.append(item)
            return readings


sensor_service = SensorService()
