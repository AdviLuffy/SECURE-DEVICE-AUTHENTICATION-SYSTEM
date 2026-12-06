"""Replay protection and challenge lifecycle manager for Secure Device Authentication System.

Ensures every cryptographic challenge is single-use, fresh, strictly bound to the target
device, and protected against concurrency race conditions and replay attacks across
threads and multi-process workers.
"""

import time
import uuid
import sqlite3
import threading
from typing import Optional, Tuple, Dict, Any
from pathlib import Path
from app.config import settings
from app.crypto import generate_secure_nonce


class ReplayProtectionManager:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = str(db_path or settings.db_path)
        self._lock = threading.Lock()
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
                CREATE TABLE IF NOT EXISTS challenges (
                    challenge_id TEXT PRIMARY KEY,
                    device_id TEXT NOT NULL,
                    nonce TEXT UNIQUE NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    is_used INTEGER NOT NULL DEFAULT 0,
                    consumed_at REAL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_challenges_nonce ON challenges(nonce)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_challenges_device ON challenges(device_id)
            """)
            conn.commit()

    def create_challenge(self, device_id: str) -> Dict[str, Any]:
        """Issue a fresh, cryptographically secure nonce for a registered device."""
        challenge_id = str(uuid.uuid4())
        nonce = generate_secure_nonce(32)
        now = time.time()
        expires_at = now + settings.challenge_expiry_seconds

        with self._lock:
            with self._get_connection() as conn:
                conn.execute("""
                    INSERT INTO challenges (
                        challenge_id, device_id, nonce, created_at, expires_at, is_used
                    ) VALUES (?, ?, ?, ?, ?, 0)
                """, (challenge_id, device_id, nonce, now, expires_at))
                conn.commit()

        return {
            "challenge_id": challenge_id,
            "device_id": device_id,
            "nonce": nonce,
            "created_at": now,
            "expires_at": expires_at,
            "ttl_seconds": settings.challenge_expiry_seconds
        }

    def validate_and_consume_nonce(self, device_id: str, nonce: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """
        Validate nonce existence, device binding, freshness, and single-use status.
        Atomically marks as used using an atomic conditional UPDATE at the SQLite database
        level, preventing race conditions even across multiple worker processes.
        
        Returns:
            (is_valid: bool, reason_code: str, challenge_record: dict or None)
        """
        now = time.time()
        with self._lock:
            with self._get_connection() as conn:
                with conn:
                    # Atomic claim: Only succeeds if nonce exists, matches device, is unused, and not expired
                    cursor = conn.execute("""
                        UPDATE challenges
                        SET is_used = 1, consumed_at = ?
                        WHERE nonce = ? AND device_id = ? AND is_used = 0 AND expires_at >= ?
                    """, (now, nonce, device_id, now))

                    if cursor.rowcount == 1:
                        # Nonce was successfully claimed atomically
                        c_cursor = conn.execute("SELECT * FROM challenges WHERE nonce = ?", (nonce,))
                        challenge = dict(c_cursor.fetchone())
                        return True, "SUCCESS", challenge

                # If atomic update did not consume exactly 1 row, diagnose failure reason
                cursor = conn.execute("SELECT * FROM challenges WHERE nonce = ?", (nonce,))
                row = cursor.fetchone()
                if not row:
                    return False, "ERR_CHALLENGE_NOT_FOUND", None

                challenge = dict(row)

                # Check device mismatch
                if challenge["device_id"] != device_id:
                    return False, "ERR_CHALLENGE_DEVICE_MISMATCH", challenge

                # Check already consumed (replay attack)
                if challenge["is_used"] == 1:
                    return False, "ERR_NONCE_REPLAYED", challenge

                # Check expiration
                if now > challenge["expires_at"]:
                    with conn:
                        conn.execute(
                            "UPDATE challenges SET is_used = 1, consumed_at = ? WHERE nonce = ?",
                            (now, nonce)
                        )
                    return False, "ERR_CHALLENGE_EXPIRED", challenge

                # Fallback for unexpected state
                return False, "ERR_NONCE_CONSUMPTION_FAILED", challenge

    def get_challenge_by_nonce(self, nonce: str) -> Optional[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.execute("SELECT * FROM challenges WHERE nonce = ?", (nonce,))
            row = cursor.fetchone()
            if row:
                return dict(row)
        return None

    def get_latest_challenge(self, device_id: str) -> Optional[Dict[str, Any]]:
        """Read-only: the most recent challenge issued for `device_id`."""
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM challenges WHERE device_id = ? ORDER BY created_at DESC LIMIT 1",
                (device_id,)
            ).fetchone()
            return dict(row) if row else None

    def purge_old_challenges(self, max_age_seconds: int = 86400):
        cutoff = time.time() - max_age_seconds
        with self._lock:
            with self._get_connection() as conn:
                conn.execute("DELETE FROM challenges WHERE expires_at < ?", (cutoff,))
                conn.commit()


replay_manager = ReplayProtectionManager()
