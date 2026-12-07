"""Authentication Service for Secure Device Authentication System.

Orchestrates the 5-step verification workflow:
1. Device existence & active status.
2. Replay protection (nonce freshness, single-use, device binding).
3. Cryptographic signature verification with registered public key.
4. Firmware measurement policy verification against server baseline.
5. Session token issuance and audit event logging.
"""

import time
from typing import Optional, Dict, Any, Tuple
from app.config import AUTH_TIMESTAMP_MAX_DRIFT_SECONDS
from app.device_registry import device_registry
from app.replay_protection import replay_manager
from app.sensor_service import sensor_service
from app.audit_log import audit_logger
from app import hardware
from app.crypto import verify_signature
from app.schemas import AuthenticationEvidence, VerificationResult


def timestamp_within_window(timestamp: int, server_now: int) -> bool:
    """True if |timestamp - server_now| <= AUTH_TIMESTAMP_MAX_DRIFT_SECONDS (both ends inclusive)."""
    return abs(timestamp - server_now) <= AUTH_TIMESTAMP_MAX_DRIFT_SECONDS


# Rejections that happen only AFTER the evidence signature was verified (see the order of
# checks in verify_device_evidence). A firmware measurement from such an attempt was signed
# by the device's registered key; one from any other rejected attempt was not.
REJECTIONS_AFTER_SIGNATURE_CHECK = ("ERR_TIMESTAMP_OUT_OF_RANGE", "ERR_FIRMWARE_MISMATCH")


class AuthenticationService:
    def verify_device_evidence(
        self,
        evidence: AuthenticationEvidence,
        client_ip: Optional[str] = None
    ) -> VerificationResult:
        device_id = evidence.device_id

        # Step 1: Check device registration and status
        device = device_registry.get_device(device_id)
        if not device:
            reason = "ERR_UNKNOWN_DEVICE"
            audit_logger.log_security_event(
                event_type="VERIFY_FAILED_UNKNOWN_DEVICE",
                severity="WARNING",
                device_id=device_id,
                reason_code=reason,
                details={"claimed_device_id": device_id}
            )
            audit_logger.log_authentication_attempt(
                device_id=device_id,
                outcome="REJECTED",
                reason_code=reason,
                firmware_measurement=evidence.firmware_measurement,
                firmware_verified=False,
                client_ip=client_ip
            )
            return VerificationResult(
                authenticated=False,
                device_id=device_id,
                status="REJECTED",
                reason_code=reason,
                message="Device identifier is not recognized in trusted registry.",
                firmware_verified=False
            )

        # Labels derived from the registered hardware_type (app.hardware), never hard-coded.
        hw_labels = {
            "is_simulated": hardware.is_simulated(device.get("hardware_type")),
            "hardware_notice": hardware.notice(device.get("hardware_type")),
        }

        if device.get("status") == "REVOKED":
            reason = "ERR_DEVICE_REVOKED"
            audit_logger.log_security_event(
                event_type="VERIFY_FAILED_DEVICE_REVOKED",
                severity="CRITICAL",
                device_id=device_id,
                reason_code=reason,
                details={"status": "REVOKED"}
            )
            audit_logger.log_authentication_attempt(
                device_id=device_id,
                outcome="REJECTED",
                reason_code=reason,
                firmware_measurement=evidence.firmware_measurement,
                firmware_verified=False,
                client_ip=client_ip
            )
            return VerificationResult(
                authenticated=False,
                device_id=device_id,
                status="REJECTED",
                reason_code=reason,
                message="Device trust status has been revoked.",
                firmware_verified=False,
                **hw_labels
            )

        # Step 2: Validate challenge nonce with replay protection
        is_fresh, replay_reason, challenge_data = replay_manager.validate_and_consume_nonce(
            device_id=device_id,
            nonce=evidence.nonce
        )
        if not is_fresh:
            severity = "CRITICAL" if replay_reason == "ERR_NONCE_REPLAYED" else "WARNING"
            audit_logger.log_security_event(
                event_type="VERIFY_FAILED_REPLAY_PROTECTION",
                severity=severity,
                device_id=device_id,
                reason_code=replay_reason,
                details={
                    "nonce": evidence.nonce,
                    "reason": replay_reason
                }
            )
            audit_logger.log_authentication_attempt(
                device_id=device_id,
                outcome="REJECTED",
                reason_code=replay_reason,
                firmware_measurement=evidence.firmware_measurement,
                firmware_verified=False,
                client_ip=client_ip
            )
            msg_map = {
                "ERR_CHALLENGE_NOT_FOUND": "Authentication challenge not found. Request a fresh challenge first.",
                "ERR_CHALLENGE_DEVICE_MISMATCH": "Challenge was issued for a different device identifier.",
                "ERR_NONCE_REPLAYED": "Security alert: Nonce has already been consumed. Replay attack detected.",
                "ERR_CHALLENGE_EXPIRED": "Authentication challenge has expired. Request a new challenge."
            }
            return VerificationResult(
                authenticated=False,
                device_id=device_id,
                status="REJECTED",
                reason_code=replay_reason,
                message=msg_map.get(replay_reason, f"Challenge validation failed: {replay_reason}"),
                firmware_verified=False,
                **hw_labels
            )

        # Step 3: Cryptographic signature verification using registered public key
        sig_valid = verify_signature(
            public_key_hex=device["public_key_hex"],
            device_id=evidence.device_id,
            nonce=evidence.nonce,
            firmware_measurement=evidence.firmware_measurement,
            protocol_version=evidence.protocol_version,
            timestamp=evidence.timestamp,
            signature_hex=evidence.signature,
            measurement_alg=evidence.measurement_alg
        )

        if not sig_valid:
            reason = "ERR_INVALID_SIGNATURE"
            audit_logger.log_security_event(
                event_type="VERIFY_FAILED_SIGNATURE",
                severity="CRITICAL",
                device_id=device_id,
                reason_code=reason,
                # No key material or submitted signature in the (dev-readable) event log.
                details={"device_id": device_id}
            )
            audit_logger.log_authentication_attempt(
                device_id=device_id,
                outcome="REJECTED",
                reason_code=reason,
                firmware_measurement=evidence.firmware_measurement,
                firmware_verified=False,
                client_ip=client_ip
            )
            return VerificationResult(
                authenticated=False,
                device_id=device_id,
                status="REJECTED",
                reason_code=reason,
                message="Cryptographic signature verification failed. Private key mismatch or tampered payload.",
                firmware_verified=False,
                **hw_labels
            )

        # Step 3b: Evidence freshness. Checked only after the signature is verified, so the
        # timestamp being judged is the one the device actually signed. The nonce has
        # already been consumed; a device whose clock is off must request a new challenge.
        server_now = int(time.time())
        if not timestamp_within_window(evidence.timestamp, server_now):
            reason = "ERR_TIMESTAMP_OUT_OF_RANGE"
            audit_logger.log_security_event(
                event_type="VERIFY_FAILED_TIMESTAMP",
                severity="WARNING",
                device_id=device_id,
                reason_code=reason,
                details={"drift_seconds": evidence.timestamp - server_now,
                         "max_drift_seconds": AUTH_TIMESTAMP_MAX_DRIFT_SECONDS}
            )
            audit_logger.log_authentication_attempt(
                device_id=device_id,
                outcome="REJECTED",
                reason_code=reason,
                firmware_measurement=evidence.firmware_measurement,
                firmware_verified=False,
                client_ip=client_ip
            )
            return VerificationResult(
                authenticated=False,
                device_id=device_id,
                status="REJECTED",
                reason_code=reason,
                message=f"Evidence timestamp is outside the allowed +/-{AUTH_TIMESTAMP_MAX_DRIFT_SECONDS} s window of server time.",
                firmware_verified=False,
                **hw_labels
            )

        # Step 4: Firmware measurement verification against server policy (constant-time comparison)
        import secrets
        expected_fw = device["expected_firmware_hash"].lower()
        submitted_fw = evidence.firmware_measurement.strip().lower()

        if not secrets.compare_digest(submitted_fw, expected_fw):
            reason = "ERR_FIRMWARE_MISMATCH"
            audit_logger.log_security_event(
                event_type="VERIFY_FAILED_FIRMWARE",
                severity="CRITICAL",
                device_id=device_id,
                reason_code=reason,
                # Record what the device claimed, never the approved policy value.
                details={"submitted_firmware_hash": submitted_fw}
            )
            audit_logger.log_authentication_attempt(
                device_id=device_id,
                outcome="REJECTED",
                reason_code=reason,
                firmware_measurement=submitted_fw,
                firmware_verified=False,
                client_ip=client_ip
            )
            # This branch is reached only after the evidence signature verified against the
            # registered key (Step 3), so the device itself reported a non-approved firmware.
            # Revoke all of its active sessions so readings from the earlier (honest) session
            # stop being accepted. An impostor (bad signature), an unknown device, or a
            # nonce/timestamp failure never gets here and so cannot log the device out.
            revoked_count = sensor_service.revoke_device_sessions(device_id)
            audit_logger.log_security_event(
                event_type="SESSIONS_REVOKED_FIRMWARE_MISMATCH",
                severity="CRITICAL",
                device_id=device_id,
                reason_code=reason,
                details={"sessions_revoked": revoked_count}
            )
            return VerificationResult(
                authenticated=False,
                device_id=device_id,
                status="REJECTED",
                reason_code=reason,
                message="Firmware integrity verification failed: measurement does not match the approved policy.",
                firmware_verified=False,
                **hw_labels
            )

        # Step 5: All checks passed - create authenticated session
        session = sensor_service.create_session(device_id=device_id)
        device_registry.update_last_authenticated(device_id=device_id)

        audit_logger.log_security_event(
            event_type="VERIFY_SUCCESS",
            severity="INFO",
            device_id=device_id,
            reason_code="AUTHENTICATION_VERIFIED",
            details={
                "session_token_prefix": session["session_token"][:12] + "...",
                "session_expires_at": session["expires_at"],
                "hardware_type": device.get("hardware_type", "SIMULATED")
            }
        )
        audit_logger.log_authentication_attempt(
            device_id=device_id,
            outcome="SUCCESS",
            reason_code="AUTHENTICATION_VERIFIED",
            firmware_measurement=submitted_fw,
            firmware_verified=True,
            client_ip=client_ip
        )

        return VerificationResult(
            authenticated=True,
            device_id=device_id,
            status="SUCCESS",
            reason_code=None,
            message="Device identity and firmware measurement successfully verified.",
            session_token=session["session_token"],
            session_id=session["session_id"],
            session_expires_at=session["expires_at"],
            firmware_verified=True,
            **hw_labels
        )


auth_service = AuthenticationService()
