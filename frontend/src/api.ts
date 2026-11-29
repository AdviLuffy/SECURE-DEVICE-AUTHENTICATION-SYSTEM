import type {
  Device,
  ChallengeResponse,
  AuthenticationEvidence,
  VerificationResult,
  SensorReading,
  SecurityEvent,
  AuthHistoryRecord,
  HealthStatus
} from './types';

const API_BASE = import.meta.env.VITE_API_URL || '';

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

  async submitSensorReading(
    deviceId: string,
    temperatureCelsius: number,
    sessionToken?: string
  ): Promise<SensorReading> {
    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (sessionToken) {
      headers['X-Device-Session-Token'] = sessionToken;
    }
    const res = await fetch(`${API_BASE}/api/sensor/readings`, {
      method: 'POST',
      headers,
      body: JSON.stringify({
        device_id: deviceId,
        temperature_celsius: temperatureCelsius,
        timestamp: Date.now() / 1000
      })
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(err.detail || `Sensor submission failed (${res.status})`);
    }
    return res.json();
  },

  async getSensorReadings(deviceId?: string): Promise<SensorReading[]> {
    const url = deviceId
      ? `${API_BASE}/api/sensor/readings?device_id=${encodeURIComponent(deviceId)}&limit=50`
      : `${API_BASE}/api/sensor/readings?limit=50`;
    const res = await fetch(url);
    if (!res.ok) throw new Error(`Failed to load readings: ${res.statusText}`);
    return res.json();
  },

  async getSecurityEvents(): Promise<SecurityEvent[]> {
    const res = await fetch(`${API_BASE}/api/security/events?limit=50`);
    if (!res.ok) throw new Error(`Failed to load security events: ${res.statusText}`);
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
