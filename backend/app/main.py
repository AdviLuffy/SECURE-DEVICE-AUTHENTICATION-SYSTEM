"""Main FastAPI application for Secure Device Authentication System."""

import time
import datetime
import secrets
import ipaddress
import threading
from typing import List, Optional, Tuple
from fastapi import FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.config import settings, validate_admin_api_key, admin_key_matches
from app import hardware
from app.crypto import (
    generate_key_pair,
    public_key_to_hex,
    private_key_to_hex,
    sign_evidence,
    calculate_sha256,
    calculate_sha384,
    PROTOCOL_VERSION,
    MEASUREMENT_ALG,
    sign_telemetry,
    TELEMETRY_PROTOCOL_VERSION
)
from app.schemas import (
    DeviceRegisterRequest,
    DeviceResponse,
    ChallengeRequest,
    ChallengeResponse,
    AuthenticationEvidence,
    VerificationResult,
    SensorReadingSubmission,
    SensorReadingResponse,
    SecurityEventResponse,
    AuthenticationHistoryResponse,
    HealthResponse,
    LatestLoginResponse,
    BlockedSummaryResponse,
)
from app.device_registry import (
    device_registry,
    seed_default_device,
    migrate_demo_device_to_sha384,
    measurement_alg_of,
    APPROVED_DEMO_FIRMWARE_HASH,
    DEMO_DEVICE_ID,
)
from app.replay_protection import replay_manager
from app.authentication_service import auth_service, REJECTIONS_AFTER_SIGNATURE_CHECK
from app.sensor_service import sensor_service
from app.audit_log import audit_logger

from contextlib import asynccontextmanager

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Refuse to start with a missing/weak/default admin key; then seed the demo device."""
    validate_admin_api_key(settings.admin_api_key)
    seed_default_device(device_registry)
    # AUTH_V2 one-time migration of the demo device's policy hash (SHA-256 -> SHA-384).
    if migrate_demo_device_to_sha384(device_registry):
        audit_logger.log_security_event(
            event_type="REGISTRY_MODIFIED",
            severity="INFO",
            device_id=DEMO_DEVICE_ID,
            reason_code="MEASUREMENT_ALG_MIGRATED",
            details={"from": "SHA-256", "to": "SHA-384",
                     "note": "Demo device policy hash re-computed for AUTH_V2 (same demo firmware string)."}
        )
    yield

app = FastAPI(
    title="Secure Device Authentication System",
    description=(
        "Prototype secure device authentication system for a Zynq-7000 ZedBoard. Ed25519 "
        "challenge-response authentication with replay protection; sensor readings accepted "
        "only from authenticated sessions. Keys are currently held in software."
    ),
    version="1.0.0",
    lifespan=lifespan
)

# Narrow CORS configuration for security
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    """Attach standard defensive security headers to all HTTP responses."""
    response: Response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def _verify_telemetry_access(
    x_admin_api_key: Optional[str] = None,
    x_device_session_token: Optional[str] = None,
    authorization: Optional[str] = None
) -> Tuple[bool, Optional[str]]:
    """
    Validates caller authorization for accessing sensitive telemetry and security logs.
    Returns (is_authorized: bool, device_id_scope: Optional[str]).
    """
    # 1. Admin API key check (constant-time)
    if admin_key_matches(x_admin_api_key):
        return True, None

    # 2. Extract session token from custom header or Bearer header
    token = x_device_session_token
    if not token and authorization and authorization.startswith("Bearer "):
        token = authorization.split("Bearer ", 1)[1].strip()

    if token:
        is_valid, _, session = sensor_service.validate_session(token)
        if is_valid and session:
            return True, session.get("device_id")

    # In development mode without explicit strict flag, allow open read access for development UI
    if settings.app_env.lower() != "production" and not settings.require_telemetry_auth:
        return True, None

    return False, None


# -------------------------------------------------------------------------
# HEALTH & TELEMETRY
# -------------------------------------------------------------------------

@app.get("/api/health", response_model=HealthResponse)
def get_health():
    """Application health and cryptographic status check."""
    devices = device_registry.list_devices()
    counts = hardware.summarize(d.get("hardware_type") for d in devices)
    return HealthResponse(
        status="HEALTHY",
        app_name=settings.app_name,
        version="1.0.0",
        environment=settings.app_env,
        active_devices_count=len(devices),
        active_sessions_count=sensor_service.get_active_sessions_count(),
        timestamp=time.time(),
        hardware_status=hardware.hardware_status(counts),
        devices_by_hardware_type=counts
    )


# -------------------------------------------------------------------------
# DEVICE REGISTRY MANAGEMENT
# -------------------------------------------------------------------------

def _device_response(d: dict) -> DeviceResponse:
    """Build a device response; all simulated/hardware labels come from app.hardware."""
    hw_type = d.get("hardware_type")
    return DeviceResponse(
        device_id=d["device_id"],
        name=d["name"],
        public_key_hex=d["public_key_hex"],
        expected_firmware_hash=d["expected_firmware_hash"],
        hardware_type=hw_type,
        hardware_label=hardware.label(hw_type),
        hardware_description=hardware.description(hw_type),
        expected_measurement_alg=measurement_alg_of(d["expected_firmware_hash"]),
        status=d["status"],
        created_at=d["created_at"],
        last_authenticated_at=d.get("last_authenticated_at"),
        is_simulated=hardware.is_simulated(hw_type),
    )


@app.get("/api/devices", response_model=List[DeviceResponse])
def list_devices():
    """List registered devices and their attestation parameters."""
    devices = device_registry.list_devices()
    return [_device_response(d) for d in devices]


@app.post("/api/devices/register", response_model=DeviceResponse)
def register_device(
    payload: DeviceRegisterRequest,
    x_admin_api_key: Optional[str] = Header(None, alias="X-Admin-API-Key")
):
    """
    Register a trusted device.
    Protected endpoint: requires administrative authorization to prevent arbitrary client registrations.
    Uses constant-time comparison to prevent timing attacks.
    """
    if not admin_key_matches(x_admin_api_key):
        audit_logger.log_security_event(
            event_type="REGISTRY_UNAUTHORIZED_ATTEMPT",
            severity="CRITICAL",
            device_id=payload.device_id,
            reason_code="ERR_UNAUTHORIZED_REGISTRY_ACCESS",
            details={"attempted_id": payload.device_id}
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized: administrative credentials required to modify trusted device registry."
        )

    dev = device_registry.register_device(
        device_id=payload.device_id,
        name=payload.name,
        public_key_hex=payload.public_key_hex,
        expected_firmware_hash=payload.expected_firmware_hash,
        hardware_type=payload.hardware_type.value
    )
    audit_logger.log_security_event(
        event_type="REGISTRY_MODIFIED",
        severity="INFO",
        device_id=payload.device_id,
        reason_code="DEVICE_REGISTERED",
        details={"name": payload.name, "hardware_type": payload.hardware_type.value}
    )
    return _device_response(dev)


# -------------------------------------------------------------------------
# AUTHENTICATION WORKFLOW
# -------------------------------------------------------------------------

@app.post("/api/authentication/challenge", response_model=ChallengeResponse)
def create_challenge(payload: ChallengeRequest):
    """
    Generate a cryptographically random, single-use, fresh nonce for a registered device.
    """
    device = device_registry.get_device(payload.device_id)
    if not device:
        audit_logger.log_security_event(
            event_type="CHALLENGE_REQUEST_REJECTED",
            severity="WARNING",
            device_id=payload.device_id,
            reason_code="ERR_UNKNOWN_DEVICE",
            details={"message": "Challenge requested for unregistered device ID"}
        )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Device '{payload.device_id}' is not registered."
        )

    if device.get("status") == "REVOKED":
        audit_logger.log_security_event(
            event_type="CHALLENGE_REQUEST_REJECTED",
            severity="CRITICAL",
            device_id=payload.device_id,
            reason_code="ERR_DEVICE_REVOKED",
            details={"message": "Challenge requested for revoked device ID"}
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Device '{payload.device_id}' trust status is revoked."
        )

    challenge = replay_manager.create_challenge(payload.device_id)
    audit_logger.log_security_event(
        event_type="CHALLENGE_ISSUED",
        severity="INFO",
        device_id=payload.device_id,
        reason_code="CHALLENGE_GENERATED",
        details={"challenge_id": challenge["challenge_id"], "ttl": challenge["ttl_seconds"]}
    )
    return ChallengeResponse(**challenge)


@app.post("/api/authentication/verify", response_model=VerificationResult)
def verify_device(evidence: AuthenticationEvidence, request: Request):
    """
    Verify device authentication evidence:
    1. Registered active device check
    2. Replay protection & challenge freshness check
    3. Ed25519 digital signature verification
    4. Firmware integrity check
    """
    client_ip = request.client.host if request.client else None
    result = auth_service.verify_device_evidence(evidence, client_ip=client_ip)

    if not result.authenticated:
        return JSONResponse(
            status_code=status.HTTP_401_UNAUTHORIZED,
            content=result.model_dump()
        )

    return result


@app.get("/api/authentication/history", response_model=List[AuthenticationHistoryResponse])
def get_auth_history(
    limit: int = Query(50, ge=1, le=200),
    x_admin_api_key: Optional[str] = Header(None, alias="X-Admin-API-Key"),
    x_device_session_token: Optional[str] = Header(None, alias="X-Device-Session-Token"),
    authorization: Optional[str] = Header(None)
):
    """Retrieve history of device authentication attempts."""
    authorized, _ = _verify_telemetry_access(
        x_admin_api_key=x_admin_api_key,
        x_device_session_token=x_device_session_token,
        authorization=authorization
    )
    if not authorized:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: valid session token or administrative credentials required."
        )

    records = audit_logger.get_auth_history(limit=limit)
    return [AuthenticationHistoryResponse(**r) for r in records]


# -------------------------------------------------------------------------
# SENSOR DATA GATING
# -------------------------------------------------------------------------

@app.post("/api/sensor/readings", response_model=SensorReadingResponse)
def submit_sensor_reading(
    reading: SensorReadingSubmission,
    x_device_session_token: Optional[str] = Header(None, alias="X-Device-Session-Token"),
    authorization: Optional[str] = Header(None)
):
    """
    Submit one SENSOR_V2 signed temperature reading (docs/PROTOCOL.md).
    Requires the session token in the header AND an Ed25519-signed body bound to the
    session's public session_id, with a strictly increasing per-session seq.
    """
    # Extract session token from custom header or Bearer authorization
    token = x_device_session_token
    if not token and authorization and authorization.startswith("Bearer "):
        token = authorization.split("Bearer ", 1)[1].strip()

    if not token:
        # Logged like every other rejected reading (e.g. a gateway forwarding a READING
        # before login or after a restart; docs/PROTOCOL.md 7.3).
        audit_logger.log_security_event(
            event_type="SENSOR_UNAUTHORIZED",
            severity="CRITICAL",
            device_id=reading.device_id,
            reason_code="ERR_MISSING_SESSION_TOKEN",
            details={"message": "Sensor reading submitted without session token", "seq": reading.seq}
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required: missing 'X-Device-Session-Token' or 'Authorization: Bearer <token>' header."
        )

    success, reason, recorded = sensor_service.submit_signed_reading(
        session_token=token,
        device_id=reading.device_id,
        session_id=reading.session_id,
        seq=reading.seq,
        timestamp=reading.timestamp,
        temperature_centi_c=reading.temperature_centi_c,
        signature=reading.signature,
    )

    if not success:
        if reason == "ERR_DEVICE_SESSION_MISMATCH":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: submitted device ID does not match the authenticated session."
            )
        elif reason in ("ERR_SESSION_EXPIRED", "ERR_SESSION_REVOKED", "ERR_SESSION_NOT_FOUND"):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Unauthorized: session invalid ({reason})."
            )
        elif reason == "ERR_SESSION_BINDING_MISMATCH":
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                                detail=f"Forbidden: signed session_id does not match the session ({reason}).")
        elif reason in ("ERR_INVALID_TELEMETRY_SIGNATURE", "ERR_TIMESTAMP_OUT_OF_RANGE"):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                                detail=f"Telemetry rejected ({reason}).")
        elif reason in ("ERR_SEQUENCE_REPLAYED", "ERR_SEQUENCE_OUT_OF_ORDER"):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                                detail=f"Telemetry rejected ({reason}).")
        else:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Sensor submission rejected: {reason}"
            )

    return SensorReadingResponse(**recorded)


@app.get("/api/sensor/readings", response_model=List[SensorReadingResponse])
def get_sensor_readings(
    limit: int = Query(50, ge=1, le=200),
    device_id: Optional[str] = Query(None),
    x_admin_api_key: Optional[str] = Header(None, alias="X-Admin-API-Key"),
    x_device_session_token: Optional[str] = Header(None, alias="X-Device-Session-Token"),
    authorization: Optional[str] = Header(None)
):
    """Retrieve stored authorized sensor readings."""
    authorized, session_device_id = _verify_telemetry_access(
        x_admin_api_key=x_admin_api_key,
        x_device_session_token=x_device_session_token,
        authorization=authorization
    )
    if not authorized:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: valid session token or administrative credentials required to view sensor telemetry."
        )

    # If scoped by device session, only return that device's telemetry
    query_dev = device_id
    if session_device_id and not admin_key_matches(x_admin_api_key):
        query_dev = session_device_id

    readings = sensor_service.get_readings(limit=limit, device_id=query_dev)
    return [SensorReadingResponse(**r) for r in readings]


@app.post("/api/sensor/sessions/revoke")
def revoke_session(
    session_token: str = Query(..., description="Session token to revoke"),
    x_admin_api_key: Optional[str] = Header(None, alias="X-Admin-API-Key"),
    x_device_session_token: Optional[str] = Header(None, alias="X-Device-Session-Token")
):
    """
    Revoke an active device session.
    Protected endpoint: requires valid administrative authorization or presentation of the valid session token.
    """
    is_admin = admin_key_matches(x_admin_api_key)
    token_presented = x_device_session_token or session_token

    if not is_admin:
        if not token_presented:
            audit_logger.log_security_event(
                event_type="UNAUTHORIZED_REVOCATION_ATTEMPT",
                severity="CRITICAL",
                reason_code="ERR_UNAUTHORIZED_REVOCATION",
                details={"message": "Revocation attempted without admin key or session token"}
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unauthorized: administrative credentials or valid session token required to revoke session."
            )

        # Non-admin callers may only revoke the session they themselves hold: a session
        # token presented in the header must be the same token named for revocation.
        if x_device_session_token and not secrets.compare_digest(
            x_device_session_token.encode("utf-8"), session_token.encode("utf-8")
        ):
            audit_logger.log_security_event(
                event_type="UNAUTHORIZED_REVOCATION_ATTEMPT",
                severity="CRITICAL",
                reason_code="ERR_REVOCATION_TOKEN_MISMATCH",
                details={"message": "Presented session token differs from the session targeted for revocation"}
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: a session token may only revoke itself; administrative credentials required to revoke other sessions."
            )

        # Validate that the token presented is actually an active valid session
        is_valid, reason, _ = sensor_service.validate_session(token_presented)
        if not is_valid:
            audit_logger.log_security_event(
                event_type="UNAUTHORIZED_REVOCATION_ATTEMPT",
                severity="WARNING",
                reason_code=f"ERR_REVOCATION_{reason}",
                details={"reason": reason}
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=f"Unauthorized: session cannot be revoked ({reason})."
            )

    revoked = sensor_service.revoke_session(session_token)
    if not revoked:
        raise HTTPException(status_code=404, detail="Session not found or already revoked.")
    
    audit_logger.log_security_event(
        event_type="SESSION_REVOKED",
        severity="INFO",
        reason_code="SESSION_REVOKED_SUCCESSFULLY",
        details={"session_prefix": session_token[:12] + "...", "revoked_by": "admin" if is_admin else "owner"}
    )
    return {"status": "SUCCESS", "message": "Session token revoked successfully."}


# -------------------------------------------------------------------------
# READ-ONLY PRESENTATION ENDPOINTS (dashboard)
# -------------------------------------------------------------------------

# Security events that record something being refused (counted as "blocked").
BLOCKED_EVENT_TYPES = (
    "CHALLENGE_REQUEST_REJECTED",
    "VERIFY_FAILED_UNKNOWN_DEVICE", "VERIFY_FAILED_DEVICE_REVOKED", "VERIFY_FAILED_REPLAY_PROTECTION",
    "VERIFY_FAILED_SIGNATURE", "VERIFY_FAILED_TIMESTAMP", "VERIFY_FAILED_FIRMWARE",
    "SENSOR_UNAUTHORIZED",
    "TELEMETRY_REJECTED_BINDING", "TELEMETRY_REJECTED_SIGNATURE", "TELEMETRY_REJECTED_TIMESTAMP",
    "TELEMETRY_REJECTED_RANGE", "TELEMETRY_REJECTED_REPLAY", "TELEMETRY_REJECTED_OUT_OF_ORDER",
    "REGISTRY_UNAUTHORIZED_ATTEMPT", "UNAUTHORIZED_REVOCATION_ATTEMPT", "SIMULATOR_ACCESS_DENIED",
)


def _require_read_access(x_admin_api_key, x_device_session_token, authorization) -> None:
    authorized, _ = _verify_telemetry_access(
        x_admin_api_key=x_admin_api_key,
        x_device_session_token=x_device_session_token,
        authorization=authorization
    )
    if not authorized:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: valid session token or administrative credentials required."
        )


def _iso_to_unix(value: Optional[str]) -> Optional[float]:
    """Registry timestamps are ISO-8601 (UTC); None if missing or unparseable."""
    if not value:
        return None
    try:
        dt = datetime.datetime.fromisoformat(value)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    return dt.timestamp()


@app.get("/api/devices/{device_id}/latest-login", response_model=LatestLoginResponse)
def get_latest_login(
    device_id: str,
    x_admin_api_key: Optional[str] = Header(None, alias="X-Admin-API-Key"),
    x_device_session_token: Optional[str] = Header(None, alias="X-Device-Session-Token"),
    authorization: Optional[str] = Header(None)
):
    """Read-only: the device's latest challenge, login attempt and session, plus the latest
    firmware measurement from an attempt whose signature was verified."""
    _require_read_access(x_admin_api_key, x_device_session_token, authorization)
    device = device_registry.get_device(device_id)
    if not device:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found.")

    now = time.time()
    expected = device["expected_firmware_hash"]
    registered_at = _iso_to_unix(device.get("created_at"))

    challenge = None
    ch = replay_manager.get_latest_challenge(device_id)
    if ch:
        challenge = {"nonce_prefix": ch["nonce"][:16], "issued_at": ch["created_at"],
                     "expires_at": ch["expires_at"], "used": bool(ch["is_used"]),
                     "consumed_at": ch.get("consumed_at")}

    attempt = None
    at = audit_logger.get_latest_auth_attempt(device_id)
    if at:
        attempt = {"timestamp": at["timestamp"], "outcome": at["outcome"], "reason_code": at["reason_code"],
                   "signature_verified": at["outcome"] == "SUCCESS"
                   or at["reason_code"] in REJECTIONS_AFTER_SIGNATURE_CHECK}

    session = None
    se = sensor_service.get_latest_session(device_id)
    if se:
        revoked = bool(se["is_revoked"])
        session = {"session_id": se.get("session_id"), "token_prefix": se["token_prefix"],
                   "created_at": se["created_at"], "expires_at": se["expires_at"], "revoked": revoked,
                   "active": (not revoked) and se["expires_at"] > now, "last_seq": int(se.get("last_seq") or 0)}

    trusted = None
    # Only logins under the current registration count: a measurement reported before a
    # re-registration was checked against the previous approved value.
    tm = audit_logger.get_latest_attempt_with_reasons(device_id, REJECTIONS_AFTER_SIGNATURE_CHECK,
                                                      since=registered_at)
    if tm and tm.get("firmware_measurement"):
        value = tm["firmware_measurement"]
        trusted = {"value": value, "timestamp": tm["timestamp"],
                   "matches_expected": value.strip().lower() == expected.strip().lower()}

    hw_type = device.get("hardware_type") or "SIMULATED"
    return LatestLoginResponse(
        device_id=device_id,
        hardware_type=hw_type,
        is_simulated=hardware.is_simulated(hw_type),
        expected_measurement=expected,
        expected_measurement_alg=measurement_alg_of(expected),
        registered_at=registered_at,
        challenge=challenge,
        attempt=attempt,
        session=session,
        trusted_measurement=trusted,
    )


@app.get("/api/security/blocked-summary", response_model=BlockedSummaryResponse)
def get_blocked_summary(
    since: Optional[float] = Query(None, ge=0, description="Unix time; count only events at or after it"),
    x_admin_api_key: Optional[str] = Header(None, alias="X-Admin-API-Key"),
    x_device_session_token: Optional[str] = Header(None, alias="X-Device-Session-Token"),
    authorization: Optional[str] = Header(None)
):
    """Read-only: counts of refused requests (security events), grouped by type and reason."""
    _require_read_access(x_admin_api_key, x_device_session_token, authorization)
    counts = audit_logger.count_events_by_type(BLOCKED_EVENT_TYPES, since=since)
    all_time = counts if since is None else audit_logger.count_events_by_type(BLOCKED_EVENT_TYPES)
    return BlockedSummaryResponse(
        since=since,
        total=sum(c["count"] for c in counts),
        all_time_total=sum(c["count"] for c in all_time),
        counts=counts,
    )


# -------------------------------------------------------------------------
# SECURITY EVENTS TELEMETRY
# -------------------------------------------------------------------------

@app.get("/api/security/events", response_model=List[SecurityEventResponse])
def get_security_events(
    limit: int = Query(50, ge=1, le=200),
    x_admin_api_key: Optional[str] = Header(None, alias="X-Admin-API-Key"),
    x_device_session_token: Optional[str] = Header(None, alias="X-Device-Session-Token"),
    authorization: Optional[str] = Header(None)
):
    """Inspect real-time security events, intrusion attempts, and verification failures."""
    authorized, _ = _verify_telemetry_access(
        x_admin_api_key=x_admin_api_key,
        x_device_session_token=x_device_session_token,
        authorization=authorization
    )
    if not authorized:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unauthorized: valid session token or administrative credentials required to access security events."
        )

    events = audit_logger.get_security_events(limit=limit)
    return [SecurityEventResponse(**e) for e in events]


# -------------------------------------------------------------------------
# SIMULATOR CONTROLLER (Safe device simulator trigger without browser secrets)
# -------------------------------------------------------------------------

# Simulated device memory. Like a real device, the simulated device keeps its own
# session token; it is held server-side here and never returned to the browser.
_sim_device_lock = threading.Lock()
_sim_device_state: dict = {"session_token": None, "session_id": None, "next_seq": 1}


def _is_loopback_client(request: Request) -> bool:
    host = request.client.host if request.client else None
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _sim_login(private_key, device_id: str) -> dict:
    """Run a normal AUTH_V2 login for the simulated device; returns the real values."""
    challenge = replay_manager.create_challenge(device_id)
    nonce = challenge["nonce"]
    now = int(time.time())
    sig = sign_evidence(private_key=private_key, device_id=device_id, nonce=nonce,
                        firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
                        protocol_version=PROTOCOL_VERSION, timestamp=now)
    evidence = AuthenticationEvidence(device_id=device_id, nonce=nonce,
                                      firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
                                      measurement_alg=MEASUREMENT_ALG, protocol_version=PROTOCOL_VERSION,
                                      timestamp=now, signature=sig)
    result = auth_service.verify_device_evidence(evidence, client_ip="127.0.0.1 (Simulator)")
    if not result.authenticated or not result.session_token or not result.session_id:
        raise HTTPException(status_code=500, detail="Authentication step failed in simulator")
    return {"nonce": nonce, "evidence": evidence, "result": result}


def _sim_held_session(private_key, device_id: str):
    """The simulated device's own session (token stays server-side). Logs in if needed.
    Returns (token, session_id, login_or_None)."""
    with _sim_device_lock:
        token, session_id = _sim_device_state["session_token"], _sim_device_state["session_id"]
    if token and session_id and sensor_service.validate_session(token)[0]:
        return token, session_id, None
    login = _sim_login(private_key, device_id)
    with _sim_device_lock:
        _sim_device_state.update(session_token=login["result"].session_token,
                                 session_id=login["result"].session_id, next_seq=1)
    return login["result"].session_token, login["result"].session_id, login


def _sim_next_seq() -> int:
    with _sim_device_lock:
        seq = _sim_device_state["next_seq"]
        _sim_device_state["next_seq"] = seq + 1
    return seq


def _sim_signed_reading(private_key, device_id: str, session_id: str, seq: int, temp_centi: int) -> dict:
    """A SENSOR_V2 reading exactly as a device would send it (no token in it)."""
    ts = int(time.time())
    return {"device_id": device_id, "protocol_version": TELEMETRY_PROTOCOL_VERSION,
            "session_id": session_id, "seq": seq, "timestamp": ts, "temperature_centi_c": temp_centi,
            "signature": sign_telemetry(private_key, device_id, session_id, seq, ts, temp_centi)}


def _sim_submit(token: str, reading: dict) -> dict:
    fields = {k: v for k, v in reading.items() if k != "protocol_version"}
    success, reason, recorded = sensor_service.submit_signed_reading(session_token=token, **fields)
    return {"status": "ACCEPTED" if success else "REJECTED",
            "reason_code": None if success else reason, "reading": recorded}


def _sim_temp_centi(temperature_celsius: Optional[float]) -> int:
    import random
    if temperature_celsius is None:
        return int(round((22.0 + random.uniform(0.5, 6.5)) * 100))
    return int(round(temperature_celsius * 100))


def _redact_verification(result: dict) -> dict:
    """Replace a bearer session token with its non-secret prefix before returning it."""
    token = result.get("session_token")
    redacted = dict(result)
    redacted["session_token"] = None
    redacted["session_token_prefix"] = (token[:12] + "...") if token else None
    return redacted


@app.post("/api/simulator/execute")
def execute_simulator_scenario(
    request: Request,
    scenario: str = Query(..., description="honest_auth | tamper_sig | tamper_firmware | replay_nonce | honest_sensor | unauthorized_sensor | spoofed_sensor | expired_session | replayed_reading | bad_telemetry_signature"),
    temperature_celsius: Optional[float] = Query(None, ge=-50.0, le=150.0, description="honest_sensor only: value to submit (random if omitted)"),
    x_admin_api_key: Optional[str] = Header(None, alias="X-Admin-API-Key")
):
    """
    Executes a simulated device scenario on the simulator side.
    Keeps device private keys and session tokens strictly within the simulator
    environment without exposing them to frontend storage or client code.
    Access: a valid admin key, or (outside production) a loopback client only.
    """
    is_admin = admin_key_matches(x_admin_api_key)
    if not is_admin:
        # Environment gate: in production, simulator is disabled unless admin key is provided
        if settings.app_env.lower() == "production":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Simulator execution is disabled in production environment."
            )
        # Network gate: the simulator signs with the demo device key, so only local callers may drive it
        if not _is_loopback_client(request):
            audit_logger.log_security_event(
                event_type="SIMULATOR_ACCESS_DENIED",
                severity="WARNING",
                reason_code="ERR_SIMULATOR_NOT_LOOPBACK",
                details={"client_host": request.client.host if request.client else None}
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Simulator execution is restricted to loopback clients."
            )

    from app.device_registry import get_demo_device_keys, APPROVED_DEMO_FIRMWARE_HASH
    from app.crypto import sign_evidence
    
    device_id = "SIM-DEV-ZED-001"
    private_key, _ = get_demo_device_keys()
    
    if scenario in ("honest_auth", "tamper_sig", "tamper_firmware"):
        # 1. Request fresh challenge from verifier
        challenge = replay_manager.create_challenge(device_id)
        nonce = challenge["nonce"]
        now = int(time.time())
        protocol_version = PROTOCOL_VERSION
        
        fw_hash = APPROVED_DEMO_FIRMWARE_HASH
        if scenario == "tamper_firmware":
            fw_hash = calculate_sha384("TAMPERED-FIRMWARE-PAYLOAD-UNAPPROVED")
            
        # Device signs evidence with its private key
        sig = sign_evidence(
            private_key=private_key,
            device_id=device_id,
            nonce=nonce,
            firmware_measurement=fw_hash,
            protocol_version=protocol_version,
            timestamp=now
        )
        
        if scenario == "tamper_sig":
            # Forged/tampered signature
            sig = ("00" if sig[:2] != "00" else "ff") + sig[2:]
            
        evidence = AuthenticationEvidence(
            device_id=device_id,
            nonce=nonce,
            firmware_measurement=fw_hash,
            protocol_version=protocol_version,
            measurement_alg=MEASUREMENT_ALG,
            timestamp=now,
            signature=sig
        )
        
        # Submit to verifier
        result = auth_service.verify_device_evidence(evidence, client_ip="127.0.0.1 (Simulator)")
        if result.authenticated and result.session_token:
            with _sim_device_lock:
                _sim_device_state.update(session_token=result.session_token,
                                         session_id=result.session_id, next_seq=1)
        return {
            "scenario": scenario,
            "challenge_nonce": nonce,
            "evidence_submitted": evidence.model_dump(),
            "verification_result": _redact_verification(result.model_dump())
        }

    elif scenario == "replay_nonce":
        # 1. Request challenge and perform honest auth first
        challenge = replay_manager.create_challenge(device_id)
        nonce = challenge["nonce"]
        now = int(time.time())
        sig = sign_evidence(
            private_key=private_key,
            device_id=device_id,
            nonce=nonce,
            firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
            protocol_version=PROTOCOL_VERSION,
            timestamp=now
        )
        evidence = AuthenticationEvidence(
            device_id=device_id,
            nonce=nonce,
            firmware_measurement=APPROVED_DEMO_FIRMWARE_HASH,
            protocol_version=PROTOCOL_VERSION,
            measurement_alg=MEASUREMENT_ALG,
            timestamp=now,
            signature=sig
        )
        # Attempt 1: consumes nonce
        first_result = auth_service.verify_device_evidence(evidence, client_ip="127.0.0.1 (Simulator)")
        
        # Attempt 2: replay exact same evidence and nonce
        replay_result = auth_service.verify_device_evidence(evidence, client_ip="127.0.0.1 (Replay Attack)")
        return {
            "scenario": scenario,
            "replayed_nonce": nonce,
            "challenge_nonce": nonce,
            "evidence_submitted": evidence.model_dump(),
            "first_attempt": _redact_verification(first_result.model_dump()),
            "replay_attempt": _redact_verification(replay_result.model_dump())
        }

    elif scenario in ("honest_sensor", "replayed_reading", "bad_telemetry_signature", "unauthorized_sensor"):
        # The simulated device's held session (logs in first if it has none / it expired).
        token, session_id, login = _sim_held_session(private_key, device_id)
        temp_centi = _sim_temp_centi(temperature_celsius)
        reading = _sim_signed_reading(private_key, device_id, session_id, _sim_next_seq(), temp_centi)
        base = {"scenario": scenario, "session_token_prefix": token[:12] + "...",
                "session_id": session_id, "reauthenticated": login is not None, "telemetry": reading}
        if login is not None:
            base.update(challenge_nonce=login["nonce"], evidence_submitted=login["evidence"].model_dump(),
                        verification_result=_redact_verification(login["result"].model_dump()))

        if scenario == "honest_sensor":
            return {**base, **_sim_submit(token, reading)}

        if scenario == "unauthorized_sensor":
            # Correctly signed reading, but sent without any session token.
            return {**base, **_sim_submit("", reading)}

        if scenario == "bad_telemetry_signature":
            sig = reading["signature"]
            reading = {**reading, "signature": ("00" if sig[:2] != "00" else "ff") + sig[2:]}
            return {**base, "telemetry": reading, **_sim_submit(token, reading)}

        # replayed_reading: submit a valid reading, then send the identical bytes again.
        first = _sim_submit(token, reading)
        replay = _sim_submit(token, reading)
        return {**base, "first_submission": first, "replayed_submission": replay,
                "status": replay["status"], "reason_code": replay["reason_code"], "reading": None}

    elif scenario == "spoofed_sensor":
        # Authenticate device A, then submit a reading claiming to be ROGUE-DEVICE-999.
        login = _sim_login(private_key, device_id)
        token, session_id = login["result"].session_token, login["result"].session_id
        reading = _sim_signed_reading(private_key, "ROGUE-DEVICE-999", session_id, 1, 4500)
        return {"scenario": scenario, "session_id": session_id, "telemetry": reading,
                **_sim_submit(token, reading)}

    elif scenario == "expired_session":
        # Fresh, separate session (not the held one), then simulated expiry.
        login = _sim_login(private_key, device_id)
        expired_token, session_id = login["result"].session_token, login["result"].session_id
        expired_prefix = expired_token[:12] + "..."

        # Simulated expiry: move only THIS session's expiry into the past instead of
        # waiting the real 300 s TTL. The token never leaves the server; no session is
        # created or extended, and the TTL itself is unchanged.
        sensor_service.expire_session_for_test(expired_token)
        audit_logger.log_security_event(
            event_type="SIMULATOR_SESSION_FORCED_EXPIRY",
            severity="INFO",
            device_id=device_id,
            reason_code="SIMULATED_EXPIRY",
            details={"session_prefix": expired_prefix,
                     "note": "Simulator moved this session's expiry into the past (demo only)."}
        )
        reading = _sim_signed_reading(private_key, device_id, session_id, 1, _sim_temp_centi(
            temperature_celsius if temperature_celsius is not None else 23.0))
        return {
            "scenario": scenario,
            "challenge_nonce": login["nonce"],
            "evidence_submitted": login["evidence"].model_dump(),
            "verification_result": _redact_verification(login["result"].model_dump()),
            "session_token_prefix": expired_prefix,
            "session_id": session_id,
            "simulated_expiry": True,
            "telemetry": reading,
            **_sim_submit(expired_token, reading),
        }

    else:
        raise HTTPException(status_code=400, detail=f"Unknown scenario: {scenario}")


@app.get("/api/simulator/info")
def get_simulator_info():
    """Information about the software simulator and the (in progress) ZedBoard hardware path."""
    return {
        "simulator_role": "Simulated Device Gateway Helper",
        "notice": "Simulated device: all cryptographic operations run in software; the demo key is held by the server-side simulator.",
        "hardware_path_in_progress": (
            "ZedBoard prototype: BME280 temperature sensor and a Caliptra-derived SHA-512/384 "
            "hash accelerator in the FPGA fabric; Ed25519 key held in software."
        ),
        "baseline_device_id": "SIM-DEV-ZED-001",
        "approved_firmware_hash": APPROVED_DEMO_FIRMWARE_HASH,
        "protocol_version": PROTOCOL_VERSION,
        "measurement_alg": MEASUREMENT_ALG
    }
