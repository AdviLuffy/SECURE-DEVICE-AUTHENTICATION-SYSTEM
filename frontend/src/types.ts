export interface Device {
  device_id: string;
  name: string;
  public_key_hex: string;
  expected_firmware_hash: string;
  hardware_type: 'SIMULATED' | 'ZEDBOARD_PROTOTYPE' | string;
  /** Display label derived by the backend from hardware_type (e.g. "Simulated"). */
  hardware_label: string;
  hardware_description: string;
  /** "SHA-384", or "SHA-256 (legacy)" for a record that predates AUTH_V2 and cannot log in. */
  expected_measurement_alg: string;
  status: string;
  created_at: string;
  last_authenticated_at: string | null;
  is_simulated: boolean;
}

export interface ChallengeResponse {
  challenge_id: string;
  device_id: string;
  nonce: string;
  created_at: number;
  expires_at: number;
  ttl_seconds: number;
}

export interface AuthenticationEvidence {
  device_id: string;
  nonce: string;
  firmware_measurement: string;
  protocol_version: 'AUTH_V2' | string;
  measurement_alg: 'SHA-384' | string;
  timestamp: number;
  signature: string;
}

export interface VerificationResult {
  authenticated: boolean;
  device_id: string;
  status: 'SUCCESS' | 'REJECTED';
  reason_code?: string;
  message: string;
  session_token?: string | null;
  /** Public SENSOR_V2 binding id (not a secret). */
  session_id?: string | null;
  /** Non-secret prefix; the simulator endpoint returns this instead of the token. */
  session_token_prefix?: string | null;
  session_expires_at?: number;
  firmware_verified: boolean;
  /** Derived from the device's hardware_type; null when the device is unknown. */
  is_simulated: boolean | null;
  hardware_notice: string | null;
}

export interface SensorReading {
  id: string;
  device_id: string;
  temperature_celsius: number;
  timestamp: number;
  timestamp_iso: string;
  authenticated_session_id: string;
  is_simulated: boolean;
  integrity_verified: boolean;
  /** SENSOR_V2 fields (null for readings stored before item 12). */
  temperature_centi_c: number | null;
  seq: number | null;
  session_id: string | null;
}

export interface SecurityEvent {
  id: string;
  event_type: string;
  severity: 'INFO' | 'WARNING' | 'CRITICAL';
  device_id: string | null;
  timestamp: number;
  timestamp_iso: string;
  reason_code: string | null;
  details: Record<string, any>;
}

export interface AuthHistoryRecord {
  id: string;
  device_id: string;
  outcome: string;
  timestamp: number;
  timestamp_iso: string;
  reason_code: string | null;
  firmware_measurement: string | null;
  firmware_verified: boolean;
  client_ip: string | null;
}

export interface HealthStatus {
  status: string;
  app_name: string;
  version: string;
  environment: string;
  active_devices_count: number;
  active_sessions_count: number;
  timestamp: number;
  hardware_status: string;
  devices_by_hardware_type: Record<string, number>;
}

/** GET /api/devices/{id}/latest-login (read-only). */
export interface LatestLogin {
  device_id: string;
  hardware_type: string;
  is_simulated: boolean;
  expected_measurement: string;
  expected_measurement_alg: string;
  /** Unix time of the device's current registration (set again on re-registration). */
  registered_at: number | null;
  challenge: {
    nonce_prefix: string;
    issued_at: number;
    expires_at: number;
    used: boolean;
    consumed_at: number | null;
  } | null;
  attempt: {
    timestamp: number;
    outcome: string;
    reason_code: string | null;
    /** True when the evidence signature was verified; only then is a measurement trusted. */
    signature_verified: boolean;
  } | null;
  session: {
    session_id: string | null;
    /** Non-secret display prefix. */
    token_prefix: string;
    created_at: number;
    expires_at: number;
    revoked: boolean;
    active: boolean;
    last_seq: number;
  } | null;
  /** Latest firmware measurement from a signature-verified attempt made under the current registration. */
  trusted_measurement: { value: string; timestamp: number; matches_expected: boolean } | null;
}

/** GET /api/security/blocked-summary (read-only). */
export interface BlockedSummary {
  since: number | null;
  total: number;
  all_time_total: number;
  counts: { event_type: string; reason_code: string | null; count: number }[];
}
