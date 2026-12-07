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
from app.config import settings, AUTH_TIMESTAMP_MAX_DRIFT_SECONDS
from app.crypto import calculate_sha256, generate_session_id, verify_telemetry_signature
from app.audit_log import audit_logger
from app.device_registry import device_registry
from app import hardware


# Existing accepted range (-50 C .. 150 C), in hundredths of a degree.
TEMP_CENTI_MIN = -5000
TEMP_CENTI_MAX = 15000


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
            # SENSOR_V2 (item 12): additive columns only. Existing rows keep NULL /
            # default values; legacy sessions without a session_id cannot submit readings.
            self._add_column_if_missing(conn, "device_sessions", "session_id", "TEXT")
            self._add_column_if_missing(conn, "device_sessions", "last_seq", "INTEGER NOT NULL DEFAULT 0")
            self._add_column_if_missing(conn, "sensor_readings", "temperature_centi_c", "INTEGER")
            self._add_column_if_missing(conn, "sensor_readings", "seq", "INTEGER")
            self._add_column_if_missing(conn, "sensor_readings", "session_id", "TEXT")
            conn.execute("""
                CREATE UNIQUE INDEX IF NOT EXISTS idx_sessions_session_id ON device_sessions(session_id)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_readings_session_seq ON sensor_readings(session_id, seq)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_sessions_hash ON device_sessions(token_hash)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_readings_time ON sensor_readings(timestamp DESC)
            """)
            conn.commit()

    @staticmethod
    def _add_column_if_missing(conn: sqlite3.Connection, table: str, column: str, decl: str) -> None:
        cols = [row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()]
        if column not in cols:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")

    def create_session(self, device_id: str) -> Dict[str, Any]:
        """Issue a fresh cryptographically random session token for an authenticated device."""
        raw_token = f"dauth_{secrets.token_urlsafe(32)}"
        token_hash = calculate_sha256(raw_token)
        token_prefix = raw_token[:12] + "..."
        # Public telemetry binding id: random, independent of the token (safe to sign/log).
        session_id = generate_session_id()
        now = time.time()
        expires_at = now + settings.session_expiry_seconds

        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO device_sessions (
                    token_hash, token_prefix, device_id, created_at, expires_at, is_revoked,
                    session_id, last_seq
                ) VALUES (?, ?, ?, ?, ?, 0, ?, 0)
            """, (token_hash, token_prefix, device_id, now, expires_at, session_id))
            conn.commit()

        return {
            "session_token": raw_token,
            "session_id": session_id,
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

    def revoke_device_sessions(self, device_id: str) -> int:
        """Revoke every active (not revoked, not expired) session of one device.
        Returns the number of sessions revoked."""
        now = time.time()
        with self._get_connection() as conn:
            cursor = conn.execute("""
                UPDATE device_sessions
                SET is_revoked = 1, revoked_at = ?
                WHERE device_id = ? AND is_revoked = 0 AND expires_at > ?
            """, (now, device_id, now))
            conn.commit()
            return cursor.rowcount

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

    def _reject(self, event_type: str, severity: str, device_id: str, reason: str,
                details: Dict[str, Any]) -> Tuple[bool, str, None]:
        audit_logger.log_security_event(
            event_type=event_type, severity=severity, device_id=device_id,
            reason_code=reason, details=details,
        )
        return False, reason, None

    def submit_signed_reading(
        self,
        session_token: str,
        device_id: str,
        session_id: str,
        seq: int,
        timestamp: int,
        temperature_centi_c: int,
        signature: str,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Accept one SENSOR_V2 reading (see docs/PROTOCOL.md). Checks, in order:
        session token valid -> device matches session -> signed session_id matches the
        session -> Ed25519 signature -> timestamp within +/-30 s -> temperature range ->
        seq strictly greater than the session's last accepted seq (atomic). Rejections
        are logged; logs carry the token prefix / session_id only, never the token.
        """
        prefix = (session_token[:12] + "...") if session_token and len(session_token) > 12 else "..."
        if not session_token:
            return self._reject("SENSOR_UNAUTHORIZED", "CRITICAL", device_id, "ERR_MISSING_SESSION_TOKEN",
                                {"message": "Sensor reading submitted without session token"})

        is_valid, reason, session = self.validate_session(session_token)
        if not is_valid:
            return self._reject("SENSOR_UNAUTHORIZED", "WARNING", device_id, reason,
                                {"session_token_prefix": prefix})

        if session["device_id"] != device_id:
            return self._reject("SENSOR_UNAUTHORIZED", "CRITICAL", device_id, "ERR_DEVICE_SESSION_MISMATCH",
                                {"claimed_device_id": device_id, "session_bound_device_id": session["device_id"]})

        if not session.get("session_id") or session["session_id"] != session_id:
            return self._reject("TELEMETRY_REJECTED_BINDING", "CRITICAL", device_id, "ERR_SESSION_BINDING_MISMATCH",
                                {"session_token_prefix": prefix, "claimed_session_id": session_id})

        device = device_registry.get_device(device_id)
        if not device or device.get("status") == "REVOKED":
            reason = "ERR_UNKNOWN_DEVICE" if not device else "ERR_DEVICE_REVOKED"
            return self._reject("SENSOR_UNAUTHORIZED", "CRITICAL", device_id, reason, {"session_id": session_id})

        if not verify_telemetry_signature(device["public_key_hex"], device_id, session_id, seq,
                                          timestamp, temperature_centi_c, signature):
            return self._reject("TELEMETRY_REJECTED_SIGNATURE", "CRITICAL", device_id, "ERR_INVALID_TELEMETRY_SIGNATURE",
                                {"session_id": session_id, "seq": seq})

        server_now = int(time.time())
        if abs(timestamp - server_now) > AUTH_TIMESTAMP_MAX_DRIFT_SECONDS:
            return self._reject("TELEMETRY_REJECTED_TIMESTAMP", "WARNING", device_id, "ERR_TIMESTAMP_OUT_OF_RANGE",
                                {"session_id": session_id, "seq": seq, "drift_seconds": timestamp - server_now,
                                 "max_drift_seconds": AUTH_TIMESTAMP_MAX_DRIFT_SECONDS})

        if not TEMP_CENTI_MIN <= temperature_centi_c <= TEMP_CENTI_MAX:
            return self._reject("TELEMETRY_REJECTED_RANGE", "WARNING", device_id, "ERR_TEMPERATURE_OUT_OF_RANGE",
                                {"session_id": session_id, "seq": seq, "temperature_centi_c": temperature_centi_c})

        reading_is_simulated = hardware.is_simulated(device.get("hardware_type"))
        temperature_celsius = temperature_centi_c / 100.0
        timestamp_iso = datetime.datetime.fromtimestamp(timestamp, tz=datetime.timezone.utc).isoformat()
        reading_id = str(uuid.uuid4())
        token_hash = session["token_hash"]

        conn = self._get_connection()
        try:
            conn.execute("BEGIN IMMEDIATE")
            # Atomic: only one request can move last_seq past this value.
            cursor = conn.execute(
                "UPDATE device_sessions SET last_seq = ? WHERE token_hash = ? AND last_seq < ?",
                (seq, token_hash, seq),
            )
            if cursor.rowcount != 1:
                last_seq = conn.execute("SELECT last_seq FROM device_sessions WHERE token_hash = ?",
                                        (token_hash,)).fetchone()["last_seq"]
                seen = conn.execute("SELECT 1 FROM sensor_readings WHERE session_id = ? AND seq = ?",
                                    (session_id, seq)).fetchone()
                conn.rollback()
                if seq == last_seq or seen:
                    return self._reject("TELEMETRY_REJECTED_REPLAY", "CRITICAL", device_id, "ERR_SEQUENCE_REPLAYED",
                                        {"session_id": session_id, "seq": seq, "last_seq": last_seq})
                return self._reject("TELEMETRY_REJECTED_OUT_OF_ORDER", "WARNING", device_id, "ERR_SEQUENCE_OUT_OF_ORDER",
                                    {"session_id": session_id, "seq": seq, "last_seq": last_seq})
            conn.execute("""
                INSERT INTO sensor_readings (
                    id, device_id, temperature_celsius, timestamp, timestamp_iso,
                    authenticated_session_id, is_simulated, integrity_verified,
                    temperature_centi_c, seq, session_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            """, (reading_id, device_id, temperature_celsius, float(timestamp), timestamp_iso,
                  session["token_prefix"], 1 if reading_is_simulated else 0,
                  temperature_centi_c, seq, session_id))
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

        audit_logger.log_security_event(
            event_type="SENSOR_RECORDED",
            severity="INFO",
            device_id=device_id,
            reason_code="READING_ACCEPTED",
            details={"temperature_centi_c": temperature_centi_c, "reading_id": reading_id,
                     "session_id": session_id, "seq": seq}
        )
        reading = {
            "id": reading_id,
            "device_id": device_id,
            "temperature_celsius": temperature_celsius,
            "temperature_centi_c": temperature_centi_c,
            "seq": seq,
            "session_id": session_id,
            "timestamp": float(timestamp),
            "timestamp_iso": timestamp_iso,
            "authenticated_session_id": session["token_prefix"],
            "is_simulated": reading_is_simulated,
            "integrity_verified": True
        }
        return True, "SUCCESS", reading

    def get_latest_session(self, device_id: str) -> Optional[Dict[str, Any]]:
        """Read-only: public fields of the device's most recent session (no token hash)."""
        conn = self._get_connection()
        try:
            row = conn.execute(
                "SELECT session_id, token_prefix, created_at, expires_at, is_revoked, last_seq "
                "FROM device_sessions WHERE device_id = ? ORDER BY created_at DESC LIMIT 1",
                (device_id,)
            ).fetchone()
            return dict(row) if row else None
        finally:
            conn.close()

    def get_readings(self, limit: int = 50, device_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            if device_id:
                cursor = conn.execute(
                    "SELECT * FROM sensor_readings WHERE device_id = ? ORDER BY timestamp DESC, seq DESC LIMIT ?",
                    (device_id, limit)
                )
            else:
                cursor = conn.execute(
                    "SELECT * FROM sensor_readings ORDER BY timestamp DESC, seq DESC LIMIT ?",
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
