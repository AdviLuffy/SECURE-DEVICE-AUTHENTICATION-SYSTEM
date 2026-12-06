import type {
  Device,
  ChallengeResponse,
  AuthenticationEvidence,
  VerificationResult,
  SensorReading,
  SecurityEvent,
  AuthHistoryRecord,
  HealthStatus,
  LatestLogin,
  BlockedSummary
} from './types';

export const API_BASE: string = import.meta.env.VITE_API_URL || '';

export const api = {
  async getHealth(): Promise<HealthStatus> {
    const res = await fetch(`${API_BASE}/api/health`);
    if (!res.ok) throw new Error(`Health check failed: ${res.statusText}`);
    return res.json();
  },

  async listDevices(): Promise<Device[]> {
    const res = await fetch(`${API_BASE}/api/devices`);
    if (!res.ok) throw new Error(`Failed to load devices: ${res.statusText}`);
    return res.json();
  },

  async createChallenge(deviceId: string): Promise<ChallengeResponse> {
    const res = await fetch(`${API_BASE}/api/authentication/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_id: deviceId })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Challenge creation failed (${res.status})`);
    }
    return res.json();
  },

  async verifyDevice(evidence: AuthenticationEvidence): Promise<VerificationResult> {
    const res = await fetch(`${API_BASE}/api/authentication/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(evidence)
    });
    // Can return 200 or 401 with payload
    const data = await res.json();
    return data;
  },

  async getSensorReadings(deviceId?: string, limit = 50): Promise<SensorReading[]> {
    const url = deviceId
      ? `${API_BASE}/api/sensor/readings?device_id=${encodeURIComponent(deviceId)}&limit=${limit}`
      : `${API_BASE}/api/sensor/readings?limit=${limit}`;
    const res = await fetch(url);
    if (!res.ok) throw new Error(`Failed to load readings: ${res.statusText}`);
    return res.json();
  },

  async getSecurityEvents(): Promise<SecurityEvent[]> {
    const res = await fetch(`${API_BASE}/api/security/events?limit=50`);
    if (!res.ok) throw new Error(`Failed to load security events: ${res.statusText}`);
    return res.json();
  },

  async getLatestLogin(deviceId: string): Promise<LatestLogin> {
    const res = await fetch(`${API_BASE}/api/devices/${encodeURIComponent(deviceId)}/latest-login`);
    if (!res.ok) throw new Error(`Failed to load latest login: ${res.statusText}`);
    return res.json();
  },

  async getBlockedSummary(since?: number): Promise<BlockedSummary> {
    const q = since !== undefined ? `?since=${since}` : '';
    const res = await fetch(`${API_BASE}/api/security/blocked-summary${q}`);
    if (!res.ok) throw new Error(`Failed to load blocked summary: ${res.statusText}`);
    return res.json();
  },

  async getAuthHistory(): Promise<AuthHistoryRecord[]> {
    const res = await fetch(`${API_BASE}/api/authentication/history?limit=50`);
    if (!res.ok) throw new Error(`Failed to load auth history: ${res.statusText}`);
    return res.json();
  },

  async executeSimulatorScenario(scenario: string, temperatureCelsius?: number): Promise<any> {
    const params = new URLSearchParams({ scenario });
    if (temperatureCelsius !== undefined) {
      params.set('temperature_celsius', String(temperatureCelsius));
    }
    const res = await fetch(`${API_BASE}/api/simulator/execute?${params.toString()}`, {
      method: 'POST'
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Simulator action failed: ${res.status}`);
    }
    return res.json();
  },

  async revokeSession(sessionToken: string): Promise<any> {
    const res = await fetch(`${API_BASE}/api/sensor/sessions/revoke?session_token=${encodeURIComponent(sessionToken)}`, {
      method: 'POST'
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Revocation failed: ${res.status}`);
    }
    return res.json();
  }
};
