"""Pydantic request and response schemas for Secure Device Authentication System."""

import re
from typing import Optional, Dict, Any, List, Literal
from pydantic import BaseModel, Field, StrictInt, field_validator

from app.hardware import HardwareType

DEVICE_ID_REGEX = re.compile(r"^[a-zA-Z0-9_\-]+$")


def validate_device_id_format(v: str) -> str:
    v = v.strip()
    if not DEVICE_ID_REGEX.match(v):
        raise ValueError("Device ID must only contain alphanumeric characters, hyphens, and underscores")
    return v


class DeviceRegisterRequest(BaseModel):
    device_id: str = Field(..., min_length=3, max_length=64, description="Unique device identifier")
    name: str = Field(..., min_length=1, max_length=128, description="Friendly device label")
    public_key_hex: str = Field(..., min_length=64, max_length=64, description="Ed25519 public key (64 hex characters)")
    expected_firmware_hash: str = Field(..., min_length=96, max_length=96,
                                        description="Approved SHA-384 firmware measurement (96 hex chars)")
    hardware_type: HardwareType = Field(
        default=HardwareType.SIMULATED,
        description="SIMULATED (server-side simulator, demo key) or ZEDBOARD_PROTOTYPE "
                    "(real ZedBoard, Ed25519 key held in software). Any other value is rejected."
    )

    @field_validator("device_id")
    @classmethod
    def validate_dev_id(cls, v: str) -> str:
        return validate_device_id_format(v)

    @field_validator("public_key_hex", "expected_firmware_hash")
    @classmethod
    def validate_hex(cls, v: str) -> str:
        v = v.strip().lower()
        if not all(c in "0123456789abcdef" for c in v):
            raise ValueError("Must be a valid hex string")
        return v


class DeviceResponse(BaseModel):
    device_id: str
    name: str
    public_key_hex: str
    expected_firmware_hash: str
    hardware_type: str
    hardware_label: str
    hardware_description: str
    # "SHA-384", or "SHA-256 (legacy)" for a record that predates AUTH_V2 and cannot log in.
    expected_measurement_alg: str
    status: str
    created_at: str
    last_authenticated_at: Optional[str] = None
    is_simulated: bool  # derived from hardware_type (app.hardware), never defaulted


class ChallengeRequest(BaseModel):
    device_id: str = Field(..., min_length=3, max_length=64, description="Target device identifier")

    @field_validator("device_id")
    @classmethod
    def validate_dev_id(cls, v: str) -> str:
        return validate_device_id_format(v)


class ChallengeResponse(BaseModel):
    challenge_id: str
    device_id: str
    nonce: str
    created_at: float
    expires_at: float
    ttl_seconds: int


class AuthenticationEvidence(BaseModel):
    """AUTH_V2 evidence (see docs/PROTOCOL.md). Every hex value is lowercase; the
    timestamp must be a JSON integer. AUTH_V1 / SHA-256 evidence is rejected (422)."""
    device_id: str = Field(..., min_length=3, max_length=64)
    nonce: str = Field(..., min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$",
                       description="Server-issued challenge nonce (32 bytes, lowercase hex)")
    firmware_measurement: str = Field(..., min_length=96, max_length=96, pattern=r"^[0-9a-f]{96}$",
                                      description="SHA-384 firmware measurement (96 lowercase hex)")
    measurement_alg: Literal["SHA-384"] = Field(..., description='Must be "SHA-384"')
    protocol_version: Literal["AUTH_V2"] = Field(..., description='Must be "AUTH_V2"')
    timestamp: StrictInt = Field(..., description="Unix time (seconds) of evidence generation; within +/-30 s of server time")
    signature: str = Field(..., min_length=128, max_length=128, pattern=r"^[0-9a-f]{128}$",
                           description="Ed25519 signature over the canonical AUTH_V2 message (64 bytes, lowercase hex)")

    @field_validator("device_id")
    @classmethod
    def validate_dev_id(cls, v: str) -> str:
        return validate_device_id_format(v)


class VerificationResult(BaseModel):
    authenticated: bool
    device_id: str
    status: str  # SUCCESS, REJECTED
    reason_code: Optional[str] = None
    message: str
    session_token: Optional[str] = None
    # Public SENSOR_V2 binding id (32 hex, random, not derived from the token).
    session_id: Optional[str] = None
    session_expires_at: Optional[float] = None
    firmware_verified: bool
    # Derived from the registered device's hardware_type; None when the device is unknown.
    is_simulated: Optional[bool] = None
    hardware_notice: Optional[str] = None


class SensorReadingSubmission(BaseModel):
    """SENSOR_V2 signed temperature reading (see docs/PROTOCOL.md). The session token
    travels only in the X-Device-Session-Token header; the signed body carries the
    public session_id. No floats: temperature is an integer in hundredths of a degree."""
    device_id: str = Field(..., min_length=3, max_length=64)
    protocol_version: Literal["SENSOR_V2"] = Field(..., description='Must be "SENSOR_V2"')
    session_id: str = Field(..., min_length=32, max_length=32, pattern=r"^[0-9a-f]{32}$",
                            description="Public session id returned by /api/authentication/verify")
    seq: StrictInt = Field(..., ge=1, le=4294967295,
                           description="Per-session sequence number, strictly increasing from 1 (gaps allowed)")
    timestamp: StrictInt = Field(..., description="Unix time (seconds); within +/-30 s of server time")
    temperature_centi_c: StrictInt = Field(..., ge=-5000, le=15000,
                                           description="Temperature in hundredths of a degree C (2508 = 25.08 C)")
    signature: str = Field(..., min_length=128, max_length=128, pattern=r"^[0-9a-f]{128}$",
                           description="Ed25519 signature over the canonical SENSOR_V2 message (lowercase hex)")

    @field_validator("device_id")
    @classmethod
    def validate_dev_id(cls, v: str) -> str:
        return validate_device_id_format(v)


class SensorReadingResponse(BaseModel):
    id: str
    device_id: str
    temperature_celsius: float
    timestamp: float
    timestamp_iso: str
    authenticated_session_id: str
    is_simulated: bool  # derived from the submitting device's hardware_type
    # SENSOR_V2 fields; NULL for readings stored before item 12.
    temperature_centi_c: Optional[int] = None
    seq: Optional[int] = None
    session_id: Optional[str] = None
    integrity_verified: bool = True


class SecurityEventResponse(BaseModel):
    id: str
    event_type: str
    severity: str
    device_id: Optional[str] = None
    timestamp: float
    timestamp_iso: str
    reason_code: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)


class AuthenticationHistoryResponse(BaseModel):
    id: str
    device_id: str
    outcome: str
    timestamp: float
    timestamp_iso: str
    reason_code: Optional[str] = None
    firmware_measurement: Optional[str] = None
    firmware_verified: bool
    client_ip: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    app_name: str
    version: str
    environment: str
    active_devices_count: int
    active_sessions_count: int
    timestamp: float
    hardware_status: str
    devices_by_hardware_type: Dict[str, int]


# -- Read-only presentation endpoints (dashboard) -------------------------------------

class LatestChallenge(BaseModel):
    nonce_prefix: str          # first 16 hex characters only
    issued_at: float
    expires_at: float
    used: bool
    consumed_at: Optional[float] = None


class LatestAttempt(BaseModel):
    timestamp: float
    outcome: str
    reason_code: Optional[str] = None
    # True when the evidence signature was verified (success, or a rejection that
    # happens after the signature check). Only then is a reported measurement trusted.
    signature_verified: bool


class LatestSession(BaseModel):
    session_id: Optional[str] = None   # public SENSOR_V2 binding id
    token_prefix: str                  # non-secret display prefix; never the token or its hash
    created_at: float
    expires_at: float
    revoked: bool
    active: bool
    last_seq: int


class TrustedMeasurement(BaseModel):
    value: str
    timestamp: float
    matches_expected: bool


class LatestLoginResponse(BaseModel):
    device_id: str
    hardware_type: str
    is_simulated: bool
    expected_measurement: str
    expected_measurement_alg: str
    # Unix time of the device's current registration (set again on every re-registration).
    registered_at: Optional[float] = None
    challenge: Optional[LatestChallenge] = None
    attempt: Optional[LatestAttempt] = None
    session: Optional[LatestSession] = None
    # Latest firmware measurement from an attempt whose signature was verified and that
    # happened at or after registered_at (older ones were judged against another policy).
    trusted_measurement: Optional[TrustedMeasurement] = None


class BlockedCount(BaseModel):
    event_type: str
    reason_code: Optional[str] = None
    count: int


class BlockedSummaryResponse(BaseModel):
    since: Optional[float] = None
    total: int
    all_time_total: int
    counts: List[BlockedCount]
