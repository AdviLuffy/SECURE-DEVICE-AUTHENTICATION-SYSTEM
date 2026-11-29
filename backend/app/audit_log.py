"""Audit and Security Event Logger for Secure Device Authentication System.

Provides persistent security telemetry, anomaly recording, and compliance logs
for authentication workflows and sensor access attempts.
"""

import time
import uuid
import json
import sqlite3
import datetime
from typing import Optional, List, Dict, Any
from pathlib import Path
from app.config import settings


class AuditLogger:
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
                CREATE TABLE IF NOT EXISTS security_events (
                    id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    device_id TEXT,
                    timestamp REAL NOT NULL,
                    timestamp_iso TEXT NOT NULL,
                    reason_code TEXT,
                    details_json TEXT
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS auth_history (
                    id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    outcome TEXT NOT NULL,
                    timestamp REAL NOT NULL,
                    timestamp_iso TEXT NOT NULL,
                    reason_code TEXT,
                    firmware_measurement TEXT,
                    firmware_verified INTEGER NOT NULL,
                    client_ip TEXT
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_security_events_time ON security_events(timestamp DESC)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_auth_history_time ON auth_history(timestamp DESC)
            """)
            conn.commit()

    def log_security_event(
        self,
        event_type: str,
        severity: str,
        device_id: Optional[str] = None,
        reason_code: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Record a security-relevant event (e.g., auth failure, replay attempt, invalid token)."""
        now = time.time()
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        event_id = str(uuid.uuid4())
        details_json = json.dumps(details or {})

        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO security_events (
                    id, event_type, severity, device_id, timestamp, timestamp_iso, reason_code, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (event_id, event_type, severity, device_id, now, now_iso, reason_code, details_json))
            conn.commit()

        return {
            "id": event_id,
            "event_type": event_type,
            "severity": severity,
            "device_id": device_id,
            "timestamp": now,
            "timestamp_iso": now_iso,
            "reason_code": reason_code,
            "details": details or {}
        }

    def log_authentication_attempt(
        self,
        device_id: str,
        outcome: str,
        reason_code: Optional[str] = None,
        firmware_measurement: Optional[str] = None,
        firmware_verified: bool = False,
        client_ip: Optional[str] = None
    ) -> Dict[str, Any]:
        """Record an authentication workflow attempt."""
        now = time.time()
        now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
        record_id = str(uuid.uuid4())

        with self._get_connection() as conn:
            conn.execute("""
                INSERT INTO auth_history (
                    id, device_id, outcome, timestamp, timestamp_iso, reason_code,
                    firmware_measurement, firmware_verified, client_ip
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                record_id, device_id, outcome, now, now_iso, reason_code,
                firmware_measurement, 1 if firmware_verified else 0, client_ip
            ))
            conn.commit()

        return {
            "id": record_id,
            "device_id": device_id,
            "outcome": outcome,
            "timestamp": now,
            "timestamp_iso": now_iso,
            "reason_code": reason_code,
            "firmware_measurement": firmware_measurement,
            "firmware_verified": firmware_verified,
            "client_ip": client_ip
        }

    def get_security_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM security_events ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            )
            rows = cursor.fetchall()
            events = []
            for row in rows:
                item = dict(row)
                try:
                    item["details"] = json.loads(item.get("details_json") or "{}")
                except Exception:
                    item["details"] = {}
                item.pop("details_json", None)
                events.append(item)
            return events

    def get_auth_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.execute(
                "SELECT * FROM auth_history ORDER BY timestamp DESC LIMIT ?",
                (limit,)
            )
            rows = cursor.fetchall()
            history = []
            for row in rows:
                item = dict(row)
                item["firmware_verified"] = bool(item["firmware_verified"])
                history.append(item)
            return history


audit_logger = AuditLogger()
