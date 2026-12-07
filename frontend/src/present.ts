// Pure presentation helpers: plain-word names for refused requests, device status,
// temperature points and formatting. No React and no fetching here.

import type { Device, LatestLogin, SecurityEvent, SensorReading } from './types';

// Security events that record something being refused. Mirrors BLOCKED_EVENT_TYPES in
// backend/app/main.py (the blocked-summary endpoint counts the same types).
export const BLOCKED_EVENT_TYPES: ReadonlySet<string> = new Set([
  'CHALLENGE_REQUEST_REJECTED',
  'VERIFY_FAILED_UNKNOWN_DEVICE', 'VERIFY_FAILED_DEVICE_REVOKED', 'VERIFY_FAILED_REPLAY_PROTECTION',
  'VERIFY_FAILED_SIGNATURE', 'VERIFY_FAILED_TIMESTAMP', 'VERIFY_FAILED_FIRMWARE',
  'SENSOR_UNAUTHORIZED',
  'TELEMETRY_REJECTED_BINDING', 'TELEMETRY_REJECTED_SIGNATURE', 'TELEMETRY_REJECTED_TIMESTAMP',
  'TELEMETRY_REJECTED_RANGE', 'TELEMETRY_REJECTED_REPLAY', 'TELEMETRY_REJECTED_OUT_OF_ORDER',
  'REGISTRY_UNAUTHORIZED_ATTEMPT', 'UNAUTHORIZED_REVOCATION_ATTEMPT', 'SIMULATOR_ACCESS_DENIED',
]);

export interface AttackName {
  /** Short category, also used to group the threat counter. */
  title: string;
  /** One plain sentence for the audience. */
  detail: string;
}

const BY_REASON: Record<string, AttackName> = {
  ERR_SEQUENCE_REPLAYED: { title: 'Replay', detail: 'a captured reading was sent again' },
  ERR_NONCE_REPLAYED: { title: 'Replay', detail: 'a used login challenge was sent again' },
  ERR_INVALID_TELEMETRY_SIGNATURE: { title: 'Tampered reading', detail: "the data no longer matches the device's signature" },
  ERR_FIRMWARE_MISMATCH: { title: 'Malicious firmware', detail: 'firmware measurement differs from the approved value' },
  ERR_INVALID_SIGNATURE: { title: 'Impostor', detail: 'login signed with the wrong key' },
  ERR_UNKNOWN_DEVICE: { title: 'Unknown device', detail: 'this device is not registered' },
  ERR_DEVICE_REVOKED: { title: 'Revoked device', detail: 'this device is no longer trusted' },
  ERR_MISSING_SESSION_TOKEN: { title: 'No session', detail: 'a reading was sent without logging in' },
  ERR_SESSION_EXPIRED: { title: 'Expired session', detail: 'a reading was sent on an expired session' },
  ERR_SESSION_NOT_FOUND: { title: 'Invalid session', detail: 'the session does not exist' },
  ERR_SESSION_REVOKED: { title: 'Invalid session', detail: 'the session was revoked' },
  ERR_SESSION_BINDING_MISMATCH: { title: 'Session misuse', detail: 'the reading is bound to a different session' },
  ERR_DEVICE_SESSION_MISMATCH: { title: 'Session misuse', detail: "the reading claims another device's session" },
  ERR_TIMESTAMP_OUT_OF_RANGE: { title: 'Stale message', detail: 'timestamp outside the ±30 s window' },
  ERR_SEQUENCE_OUT_OF_ORDER: { title: 'Out-of-order reading', detail: 'sequence number went backwards' },
  ERR_TEMPERATURE_OUT_OF_RANGE: { title: 'Out-of-range reading', detail: 'temperature outside the accepted range' },
  ERR_CHALLENGE_EXPIRED: { title: 'Invalid challenge', detail: 'the login challenge had expired' },
  ERR_CHALLENGE_NOT_FOUND: { title: 'Invalid challenge', detail: 'the login challenge does not exist' },
  ERR_CHALLENGE_DEVICE_MISMATCH: { title: 'Invalid challenge', detail: 'the challenge was issued to another device' },
};

/** Plain-word name for a refused request, or null if the event is not a refusal. */
export function attackName(eventType: string, reasonCode: string | null): AttackName | null {
  if (!BLOCKED_EVENT_TYPES.has(eventType)) return null;
  return (reasonCode && BY_REASON[reasonCode]) || { title: 'Request refused', detail: 'the server refused this request' };
}

export const isBlocked = (e: SecurityEvent): boolean => BLOCKED_EVENT_TYPES.has(e.event_type);

export const REAUTH_WINDOW_S = 15;

/** A refused reading without a session is normal after a link drop or gateway restart:
 *  true when the same device logged in successfully within REAUTH_WINDOW_S afterwards. */
export function reauthenticatedAfter(e: SecurityEvent, events: SecurityEvent[]): boolean {
  if (e.reason_code !== 'ERR_MISSING_SESSION_TOKEN' || !e.device_id) return false;
  return events.some(x =>
    x.event_type === 'VERIFY_SUCCESS' && x.device_id === e.device_id &&
    x.timestamp > e.timestamp && x.timestamp <= e.timestamp + REAUTH_WINDOW_S);
}

/** Threat counter: summary rows grouped by plain-word title, largest first. */
export function groupCounts(counts: { event_type: string; reason_code: string | null; count: number }[]) {
  const by = new Map<string, number>();
  for (const c of counts) {
    const name = attackName(c.event_type, c.reason_code);
    if (name) by.set(name.title, (by.get(name.title) ?? 0) + c.count);
  }
  return [...by.entries()].map(([title, count]) => ({ title, count })).sort((a, b) => b.count - a.count);
}

// ---------------------------------------------------------------- device and data

/** Default device: the first one that is not simulated, else the first one. */
export function defaultDevice(devices: Device[]): Device | undefined {
  return devices.find(d => !d.is_simulated) ?? devices[0];
}

export type StatusTone = 'ok' | 'bad' | 'warn' | 'idle';

export function deviceStatus(login: LatestLogin | null, nowS: number): { text: string; tone: StatusTone; detail: string } {
  // Logins and ended sessions from before the current registration (e.g. before the board
  // was re-registered with new firmware) say nothing about the device as registered now.
  const since = login?.registered_at ?? null;
  const current = (t: number) => since === null || t >= since;
  const a = login?.attempt && current(login.attempt.timestamp) ? login.attempt : null;
  const rawS = login?.session ?? null;
  const s = rawS && (rawS.active || current(rawS.created_at)) ? rawS : null;
  const laterRejection = a && a.outcome !== 'SUCCESS' && (!s || a.timestamp > s.created_at) ? a : null;
  // An active session wins: a rejected attempt by someone else (e.g. an impostor) does not
  // end the real device's session, so say both.
  if (s && s.active && s.expires_at > nowS) {
    return laterRejection
      ? { text: 'Authenticated', tone: 'ok', detail: `latest login attempt rejected (${laterRejection.reason_code ?? 'no reason code'})` }
      : { text: 'Authenticated', tone: 'ok', detail: `session expires in ${countdown(s.expires_at - nowS)}` };
  }
  // A signed firmware mismatch makes the server revoke every session of the device
  // (docs/PROTOCOL.md section 1), so it stays blocked until it logs in with approved firmware.
  if (laterRejection?.reason_code === 'ERR_FIRMWARE_MISMATCH') {
    return { text: 'Firmware mismatch — device blocked', tone: 'bad', detail: 'sessions revoked; waiting for approved firmware' };
  }
  if (laterRejection) {
    return { text: 'Login rejected', tone: 'bad', detail: laterRejection.reason_code ?? 'no reason code' };
  }
  if (s && s.revoked) return { text: 'Session revoked', tone: 'warn', detail: 'waiting for a new login' };
  if (s) return { text: 'Session expired', tone: 'warn', detail: 'waiting for a new login' };
  return { text: 'Not logged in', tone: 'idle', detail: 'waiting for the device' };
}

export type FirmwareVerdict = 'MATCH' | 'MISMATCH' | 'AWAITING';

/** Firmware check of the selected device. The backend only returns a measurement reported
 *  under the current registration, so stale data never shows as MISMATCH. */
export function firmwareVerdict(login: LatestLogin | null): FirmwareVerdict {
  const t = login?.trusted_measurement ?? null;
  if (!t) return 'AWAITING';
  return t.matches_expected ? 'MATCH' : 'MISMATCH';
}

export const AWAITING_FIRMWARE_TEXT = 'Awaiting first login with approved firmware';

export const toneColor = (tone: StatusTone): string =>
  tone === 'ok' ? '#10B981' : tone === 'bad' ? '#EF4444' : tone === 'warn' ? '#F59E0B' : '#666';

export const celsiusOf = (r: SensorReading): number =>
  r.temperature_centi_c !== null ? r.temperature_centi_c / 100 : r.temperature_celsius;

export interface TempPoint { t: number; c: number; seq: number | null }

/** Readings inside the last `windowS` seconds, oldest first. */
export function windowPoints(readings: SensorReading[], nowS: number, windowS = 300): TempPoint[] {
  return readings
    .filter(r => r.timestamp >= nowS - windowS)
    .map(r => ({ t: r.timestamp, c: celsiusOf(r), seq: r.seq }))
    .sort((a, b) => a.t - b.t);
}

/** Change over roughly the last `spanS` seconds (null with too little data). */
export function recentDelta(points: TempPoint[], spanS = 60): number | null {
  if (points.length < 2) return null;
  const last = points[points.length - 1];
  const ref = [...points].reverse().find(p => p.t <= last.t - spanS) ?? points[0];
  return ref === last ? null : last.c - ref.c;
}

// ---------------------------------------------------------------- formatting

/** "33ea1f43…a895": head and tail of a long hex value. */
export const shortHex = (v: string | null | undefined, head = 8, tail = 4): string =>
  !v ? '—' : v.length <= head + tail + 1 ? v : `${v.slice(0, head)}…${v.slice(-tail)}`;

export const clock = (unixS: number): string => new Date(unixS * 1000).toLocaleTimeString();

/** "12 s ago", "5 min ago", "29 h ago", "3 days ago". */
export function ago(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 48 * 3600) return `${Math.floor(s / 3600)} h ago`;
  const d = Math.floor(s / 86400);
  return `${d} day${d === 1 ? '' : 's'} ago`;
}

export function countdown(seconds: number): string {
  const s = Math.max(0, Math.round(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
}

/** Plain-word title for a reason code alone (login strip), or null. */
export const reasonTitle = (reasonCode: string | null): string | null =>
  (reasonCode && BY_REASON[reasonCode]?.title) || null;
