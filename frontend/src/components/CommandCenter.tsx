import React, { useState, useEffect } from 'react';
import {
  RefreshCw,
  AlertTriangle,
  RotateCcw,
  XCircle,
  ArrowLeft,
  ArrowRight,
  Lock
} from 'lucide-react';
import { api } from '../api';
import type {
  Device,
  VerificationResult,
  SensorReading,
  SecurityEvent,
  AuthHistoryRecord,
  HealthStatus
} from '../types';
import { badgeClassFor, sourceLabelFor } from '../hardware';

interface CommandCenterProps {
  onBackToHome: () => void;
}

export const CommandCenter: React.FC<CommandCenterProps> = ({ onBackToHome }) => {
  // State
  const [devices, setDevices] = useState<Device[]>([]);
  const [selectedDevice, setSelectedDevice] = useState<string>('SIM-DEV-ZED-001');
  const [, setHealth] = useState<HealthStatus | null>(null);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [authHistory, setAuthHistory] = useState<AuthHistoryRecord[]>([]);
  const [readings, setReadings] = useState<SensorReading[]>([]);
  
  // Active session state
  // Only the non-secret prefix of the simulated device's session; the token stays server-side.
  const [simSessionPrefix, setSimSessionPrefix] = useState<string>('');
  const [lastVerifyResult, setLastVerifyResult] = useState<VerificationResult | null>(null);
  
  // Loading & error states
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [actionMessage, setActionMessage] = useState<{ text: string; type: 'success' | 'error' | 'info' } | null>(null);
  const [backendError, setBackendError] = useState<string | null>(null);

  // Manual sensor input
  const [manualTemp, setManualTemp] = useState<number>(24.5);

  // Active operational log tab
  const [activeLogTab, setActiveLogTab] = useState<'events' | 'history'>('events');

  // Initial and periodic sync
  const refreshAllData = async () => {
    setIsLoading(true);
    setBackendError(null);
    try {
      const [h, devList, evList, histList, readList] = await Promise.all([
        api.getHealth().catch(e => { setBackendError(e.message); return null; }),
        api.listDevices().catch(() => []),
        api.getSecurityEvents().catch(() => []),
        api.getAuthHistory().catch(() => []),
        api.getSensorReadings().catch(() => [])
      ]);

      if (h) setHealth(h);
      setDevices(devList);
      setEvents(evList);
      setAuthHistory(histList);
      setReadings(readList);
      if (devList.length > 0 && !selectedDevice) {
        setSelectedDevice(devList[0].device_id);
      }
    } catch (err: any) {
      setBackendError(err.message || 'Failed to connect to backend.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    refreshAllData();
    const interval = setInterval(refreshAllData, 10000);
    return () => clearInterval(interval);
  }, []);

  // Simulator Scenario Trigger
  const handleRunScenario = async (scenarioName: string, label: string) => {
    setIsLoading(true);
    setActionMessage({ text: `Executing ${label}...`, type: 'info' });
    try {
      const res = await api.executeSimulatorScenario(scenarioName);
      
      if (res.verification_result) {
        setLastVerifyResult(res.verification_result);
        if (res.verification_result.session_token_prefix) {
          setSimSessionPrefix(res.verification_result.session_token_prefix);
        }
      } else if (res.first_attempt && res.replay_attempt) {
        setLastVerifyResult(res.replay_attempt);
      }

      if (res.status === 'ACCEPTED' || res.verification_result?.authenticated) {
        setActionMessage({ text: `✓ ${label} succeeded: Attestation checks passed.`, type: 'success' });
      } else {
        const reason = res.reason_code || res.verification_result?.reason_code || 'REJECTED';
        setActionMessage({ text: `✗ ${label}: Server correctly rejected (${reason}).`, type: 'error' });
      }

      await refreshAllData();
    } catch (err: any) {
      setActionMessage({ text: `Execution failed: ${err.message}`, type: 'error' });
    } finally {
      setIsLoading(false);
    }
  };

  // Submit manual sensor reading.
  // Authorized path: the simulated device submits using the session it holds server-side.
  // Unauthorized path: the browser posts directly with no session token (expected 401).
  const handleSendSensor = async (useToken: boolean, spoofDevice: boolean = false) => {
    setIsLoading(true);
    const targetDev = spoofDevice ? 'ROGUE-DEVICE-999' : selectedDevice;

    try {
      let reading: SensorReading;
      if (useToken) {
        const res = await api.executeSimulatorScenario('honest_sensor', manualTemp);
        if (res.status !== 'ACCEPTED' || !res.reading) {
          throw new Error(res.reason_code || 'Reading rejected');
        }
        if (res.session_token_prefix) setSimSessionPrefix(res.session_token_prefix);
        reading = res.reading;
      } else {
        reading = await api.submitSensorReading(targetDev, manualTemp, undefined);
      }
      setActionMessage({
        text: `✓ Telemetry Accepted (${sourceLabelFor(reading.is_simulated)}): ${reading.temperature_celsius}°C recorded under authenticated session ${reading.authenticated_session_id}`,
        type: 'success'
      });
      await refreshAllData();
    } catch (err: any) {
      setActionMessage({
        text: `✗ Telemetry Rejected: ${err.message}`,
        type: 'error'
      });
      await refreshAllData();
    } finally {
      setIsLoading(false);
    }
  };

  const currentDevObj = devices.find(d => d.device_id === selectedDevice) || devices[0];
  const latestReading = readings.length > 0 ? readings[0] : null;

  return (
    <div style={{ maxWidth: '1200px', margin: '0 auto', padding: '40px 24px 150px' }}>
      
      {/* ================================================================= */}
      {/* EDITORIAL PAGE INTRODUCTION (Matches Homepage Style)              */}
      {/* ================================================================= */}
      <div style={{ marginBottom: '40px' }}>
        
        {/* Navigation back and sync controls */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <button
            onClick={onBackToHome}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '6px',
              background: 'none',
              border: 'none',
              color: '#777',
              fontSize: '11px',
              textTransform: 'uppercase',
              letterSpacing: '0.14em',
              cursor: 'pointer',
              padding: 0,
              transition: 'color 0.15s ease'
            }}
            onMouseEnter={e => e.currentTarget.style.color = '#F5F5F5'}
            onMouseLeave={e => e.currentTarget.style.color = '#777'}
          >
            <ArrowLeft size={13} />
            <span>Return to Overview</span>
          </button>

          <button
            onClick={refreshAllData}
            disabled={isLoading}
            className="btn-action"
            title="Synchronize backend state"
          >
            <RefreshCw size={12} className={isLoading ? 'pulse-indicator' : ''} />
            <span>Sync Gateway</span>
          </button>
        </div>

        {/* Section Eyebrow */}
        <div style={{ marginBottom: '12px' }}>
          <span className="section-num">SECURITY OPERATIONS / 01</span>
          <div className="accent-line-left" />
        </div>

        {/* Editorial Heading */}
        <h1
          style={{
            fontSize: 'clamp(32px, 4.2vw, 48px)',
            fontWeight: 700,
            letterSpacing: '-0.03em',
            lineHeight: 1.1,
            color: '#F5F5F5',
            margin: '0 0 10px'
          }}
        >
          Command Center
        </h1>

        {/* Supporting Copy */}
        <p style={{ fontSize: '15px', color: '#8E8E8E', margin: 0, maxWidth: '640px', lineHeight: 1.6 }}>
          Device identity, firmware integrity, and sensor access.
        </p>
      </div>

      {/* Backend Alert (if disconnected) */}
      {backendError && (
        <div style={{ marginBottom: '28px', padding: '14px 18px', borderRadius: '6px', backgroundColor: 'rgba(239, 68, 68, 0.06)', border: '1px solid rgba(239, 68, 68, 0.25)', color: '#FCA5A5', display: 'flex', alignItems: 'center', gap: '12px', fontSize: '13px' }}>
          <AlertTriangle size={17} style={{ flexShrink: 0 }} />
          <div>
            <strong>Gateway Connection Error:</strong> {backendError}. Ensure the Python verifier is active on <code>127.0.0.1:8000</code>.
          </div>
        </div>
      )}

      {/* Operational Message Banner */}
      {actionMessage && (
        <div style={{
          marginBottom: '28px',
          padding: '12px 18px',
          borderRadius: '6px',
          backgroundColor: actionMessage.type === 'success' ? 'rgba(16, 185, 129, 0.06)' : actionMessage.type === 'error' ? 'rgba(239, 68, 68, 0.06)' : '#0C0C0C',
          border: `1px solid ${actionMessage.type === 'success' ? 'rgba(16, 185, 129, 0.2)' : actionMessage.type === 'error' ? 'rgba(239, 68, 68, 0.25)' : '#262626'}`,
          color: actionMessage.type === 'success' ? '#6EE7B7' : actionMessage.type === 'error' ? '#FCA5A5' : '#D4D4D4',
          fontSize: '13px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center'
        }}>
          <div>{actionMessage.text}</div>
          <button onClick={() => setActionMessage(null)} style={{ background: 'none', border: 'none', color: 'inherit', cursor: 'pointer', fontSize: '16px', lineHeight: 1 }}>×</button>
        </div>
      )}

      {/* ================================================================= */}
      {/* COMPACT HORIZONTAL INFORMATION RIBBON (No boxy 4-card grid)       */}
      {/* ================================================================= */}
      <div className="overview-ribbon">
        
        {/* Col 1: Device Identifier */}
        <div className="overview-ribbon-col">
          <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.14em', color: '#555', marginBottom: '6px' }}>
            DEVICE IDENTIFIER
          </div>
          <div className="font-mono" style={{ fontSize: '16px', color: '#F5F5F5', fontWeight: 600 }}>
            {currentDevObj ? currentDevObj.device_id : '—'}
          </div>
          <div style={{ fontSize: '11px', color: '#777', marginTop: '4px' }}>
            {currentDevObj ? currentDevObj.name : 'No device registered'}
          </div>
        </div>

        {/* Col 2: System Status */}
        <div className="overview-ribbon-col">
          <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.14em', color: '#555', marginBottom: '6px' }}>
            DEVICE ATTRIBUTION
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span className="status-dot status-dot-grey" />
            <span style={{ fontSize: '14px', color: '#DDD', fontWeight: 500 }}>{currentDevObj ? currentDevObj.hardware_label : '—'}</span>
          </div>
          <div style={{ fontSize: '11px', color: '#777', marginTop: '4px' }}>
            {currentDevObj ? currentDevObj.hardware_description : ''}
          </div>
        </div>

        {/* Col 3: Latest Authentication */}
        <div className="overview-ribbon-col">
          <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.14em', color: '#555', marginBottom: '6px' }}>
            AUTHENTICATION STATUS
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span className={`status-dot ${lastVerifyResult?.authenticated || currentDevObj?.last_authenticated_at ? 'status-dot-green' : 'status-dot-amber'}`} />
            <span style={{ fontSize: '14px', color: lastVerifyResult?.authenticated || currentDevObj?.last_authenticated_at ? '#10B981' : '#F59E0B', fontWeight: 500 }}>
              {lastVerifyResult ? (lastVerifyResult.authenticated ? 'Verified' : 'Rejected') : (currentDevObj?.last_authenticated_at ? 'Verified' : 'Pending Check')}
            </span>
          </div>
          <div style={{ fontSize: '11px', color: '#777', marginTop: '4px' }}>
            {simSessionPrefix ? 'Active Session Granted' : (currentDevObj?.last_authenticated_at ? `Verified at ${new Date(currentDevObj.last_authenticated_at).toLocaleTimeString()}` : 'Awaiting attestation')}
          </div>
        </div>

        {/* Col 4: Recent Sensor Reading */}
        <div className="overview-ribbon-col">
          <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.14em', color: '#555', marginBottom: '6px' }}>
            LATEST TELEMETRY
          </div>
          <div style={{ fontSize: '18px', fontWeight: 600, color: latestReading ? '#F5F5F5' : '#666' }}>
            {latestReading ? `${latestReading.temperature_celsius.toFixed(1)} °C` : '—'}
          </div>
          <div style={{ fontSize: '11px', color: '#777', marginTop: '4px' }}>
            {latestReading ? `Admitted at ${new Date(latestReading.timestamp * 1000).toLocaleTimeString()}` : 'No readings admitted yet'}
          </div>
        </div>

      </div>

      {/* ================================================================= */}
      {/* MAIN OPERATIONAL SPLIT LAYOUT                                     */}
      {/* ================================================================= */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(12, 1fr)', gap: '32px', marginBottom: '40px' }}>
        
        {/* PRIMARY AREA: Authentication Workflow & Attack Testing (7 cols) */}
        <div style={{ gridColumn: 'span 7' }}>
          
          {/* Authentication Workflow Header */}
          <div style={{ paddingBottom: '16px', borderBottom: '1px solid #1C1C1C', marginBottom: '24px' }}>
            <div style={{ fontSize: '11px', letterSpacing: '0.14em', textTransform: 'uppercase', color: '#686868', marginBottom: '6px' }}>
              PRIMARY OPERATION
            </div>
            <h2 style={{ fontSize: '20px', fontWeight: 600, color: '#F5F5F5' }}>
              Authentication Workflow
            </h2>
            <p style={{ fontSize: '13px', color: '#888', marginTop: '4px', lineHeight: 1.5 }}>
              The server generates a 256-bit single-use challenge, verifies the device's Ed25519 digital signature, and validates firmware integrity against approved policy.
            </p>
          </div>

          {/* Sequential 4-Step Indicator */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '10px', marginBottom: '24px' }}>
            <div style={{ padding: '10px 12px', borderLeft: '1px solid #242424' }}>
              <div style={{ fontSize: '9px', letterSpacing: '0.1em', color: '#555', textTransform: 'uppercase' }}>STEP 01</div>
              <div style={{ fontSize: '12px', color: '#DDD', fontWeight: 500 }}>Nonce</div>
            </div>
            <div style={{ padding: '10px 12px', borderLeft: '1px solid #242424' }}>
              <div style={{ fontSize: '9px', letterSpacing: '0.1em', color: '#555', textTransform: 'uppercase' }}>STEP 02</div>
              <div style={{ fontSize: '12px', color: '#DDD', fontWeight: 500 }}>Evidence</div>
            </div>
            <div style={{ padding: '10px 12px', borderLeft: '1px solid #242424' }}>
              <div style={{ fontSize: '9px', letterSpacing: '0.1em', color: '#555', textTransform: 'uppercase' }}>STEP 03</div>
              <div style={{ fontSize: '12px', color: '#DDD', fontWeight: 500 }}>Verify</div>
            </div>
            <div style={{ padding: '10px 12px', borderLeft: '1px solid #242424' }}>
              <div style={{ fontSize: '9px', letterSpacing: '0.1em', color: '#10B981', textTransform: 'uppercase' }}>STEP 04</div>
              <div style={{ fontSize: '12px', color: '#DDD', fontWeight: 500 }}>Authorize</div>
            </div>
          </div>

          {/* Primary Action Button (Matches Homepage Style) */}
          <div style={{ marginBottom: '28px' }}>
            <button
              onClick={() => handleRunScenario('honest_auth', 'Honest Device Attestation')}
              disabled={isLoading}
              className="btn-pill-primary"
              style={{ padding: '13px 28px', fontSize: '13px', width: '100%' }}
            >
              <span>Execute Authentication Flow</span>
              <ArrowRight size={15} />
            </button>
            <div style={{ fontSize: '11px', color: '#777', marginTop: '8px', textAlign: 'center' }}>
              <span className="badge badge-simulated" style={{ marginRight: '6px' }}>Simulated</span>
              Runs the server-side simulator for SIM-DEV-ZED-001 (demo key).
            </div>
          </div>

          {/* Live Verifier Result Container (Refined border & typography) */}
          <div style={{ backgroundColor: '#080808', border: '1px solid #1C1C1C', borderRadius: '6px', padding: '20px', marginBottom: '36px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px', paddingBottom: '10px', borderBottom: '1px solid #141414' }}>
              <span style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.14em', color: '#666', fontWeight: 600 }}>
                VERIFICATION OUTCOME
              </span>
              {lastVerifyResult ? (
                <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                  <span className={`status-dot ${lastVerifyResult.authenticated ? 'status-dot-green' : 'status-dot-red'}`} />
                  <span style={{ fontSize: '11px', fontWeight: 600, color: lastVerifyResult.authenticated ? '#10B981' : '#EF4444' }}>
                    {lastVerifyResult.status} {lastVerifyResult.reason_code ? `(${lastVerifyResult.reason_code})` : ''}
                  </span>
                </div>
              ) : (
                <span style={{ fontSize: '11px', color: '#555' }}>Awaiting Execution</span>
              )}
            </div>

            {lastVerifyResult ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '12px' }}>
                <div style={{ color: lastVerifyResult.authenticated ? '#D4D4D4' : '#FCA5A5', lineHeight: 1.5 }}>
                  {lastVerifyResult.message}
                </div>
                {lastVerifyResult.session_token_prefix && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: '8px', marginTop: '6px' }}>
                    <span style={{ color: '#666', fontSize: '11px' }}>Session Token:</span>
                    <span className="font-mono" style={{ color: '#10B981', fontSize: '11px', backgroundColor: '#040404', border: '1px solid #1C1C1C', padding: '3px 8px', borderRadius: '4px' }}>
                      {lastVerifyResult.session_token_prefix}
                    </span>
                  </div>
                )}
                <div style={{ fontSize: '11px', color: '#555', marginTop: '4px' }}>
                  {lastVerifyResult.hardware_notice ?? ''}
                </div>
              </div>
            ) : (
              <div style={{ fontSize: '12px', color: '#555', lineHeight: 1.5 }}>
                Click <strong>Execute Authentication Flow</strong> to challenge the device, sign canonical evidence with the edge private key, and verify attestation with the backend gateway.
              </div>
            )}
          </div>

          {/* Security Testing Controls (Compact, Neutral Outline Buttons) */}
          <div style={{ borderTop: '1px solid #1A1A1A', paddingTop: '24px' }}>
            <div style={{ marginBottom: '14px' }}>
              <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.14em', color: '#686868', fontWeight: 600 }}>
                SECURITY TESTS
              </div>
              <div style={{ fontSize: '12px', color: '#777', marginTop: '2px' }}>
                Simulated attack scenarios run by the server-side simulator against the verifier.
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: '10px' }}>
              
              <button
                onClick={() => handleRunScenario('tamper_sig', 'Forged Signature Attack')}
                disabled={isLoading}
                className="btn-test-control"
              >
                <XCircle size={14} style={{ color: '#888', flexShrink: 0 }} />
                <div>
                  <div style={{ color: '#E0E0E0' }}>Forged Signature</div>
                  <div style={{ fontSize: '10px', color: '#666' }}>Tests ERR_INVALID_SIGNATURE</div>
                </div>
              </button>

              <button
                onClick={() => handleRunScenario('tamper_firmware', 'Tampered Firmware Attack')}
                disabled={isLoading}
                className="btn-test-control"
              >
                <AlertTriangle size={14} style={{ color: '#888', flexShrink: 0 }} />
                <div>
                  <div style={{ color: '#E0E0E0' }}>Tampered Firmware</div>
                  <div style={{ fontSize: '10px', color: '#666' }}>Tests ERR_FIRMWARE_MISMATCH</div>
                </div>
              </button>

              <button
                onClick={() => handleRunScenario('replay_nonce', 'Nonce Replay Attack')}
                disabled={isLoading}
                className="btn-test-control"
              >
                <RotateCcw size={14} style={{ color: '#888', flexShrink: 0 }} />
                <div>
                  <div style={{ color: '#E0E0E0' }}>Nonce Replay</div>
                  <div style={{ fontSize: '10px', color: '#666' }}>Tests ERR_NONCE_REPLAYED</div>
                </div>
              </button>

              <button
                onClick={() => handleSendSensor(false, false)}
                disabled={isLoading}
                className="btn-test-control"
              >
                <Lock size={14} style={{ color: '#888', flexShrink: 0 }} />
                <div>
                  <div style={{ color: '#E0E0E0' }}>Unauthorized Sensor</div>
                  <div style={{ fontSize: '10px', color: '#666' }}>Tests HTTP 401 Gating</div>
                </div>
              </button>

            </div>
          </div>

        </div>

        {/* SECONDARY AREA: Sensor Telemetry & Firmware Integrity (5 cols) */}
        <div style={{ gridColumn: 'span 5', display: 'flex', flexDirection: 'column', gap: '36px' }}>
          
          {/* Sensor Telemetry Section */}
          <div>
            <div style={{ paddingBottom: '14px', borderBottom: '1px solid #1C1C1C', marginBottom: '18px' }}>
              <div style={{ fontSize: '10px', letterSpacing: '0.14em', textTransform: 'uppercase', color: '#686868', marginBottom: '4px' }}>
                DATA INGESTION
              </div>
              <h2 style={{ fontSize: '18px', fontWeight: 600, color: '#F5F5F5' }}>
                Sensor Telemetry
              </h2>
              <div style={{ fontSize: '12px', color: '#777', marginTop: '2px' }}>
                Strictly gated behind active authenticated session tokens
              </div>
            </div>

            {/* Restrained Temperature-entry Form */}
            <div style={{ display: 'flex', gap: '10px', alignItems: 'center', marginBottom: '20px' }}>
              <div style={{ position: 'relative', width: '100px' }}>
                <input
                  type="number"
                  step="0.1"
                  min="-40"
                  max="120"
                  value={manualTemp}
                  onChange={e => setManualTemp(parseFloat(e.target.value) || 0)}
                  style={{
                    width: '100%',
                    padding: '9px 12px',
                    backgroundColor: '#080808',
                    border: '1px solid #222',
                    borderRadius: '9999px',
                    color: '#F5F5F5',
                    fontSize: '13px',
                    outline: 'none'
                  }}
                />
                <span style={{ position: 'absolute', right: '12px', top: '9px', fontSize: '12px', color: '#666' }}>°C</span>
              </div>

              <button
                onClick={() => handleSendSensor(true, false)}
                disabled={isLoading || !simSessionPrefix}
                className="btn-pill-secondary"
                style={{ flex: 1, padding: '9px 16px', fontSize: '12px' }}
                title={!simSessionPrefix ? 'Must authenticate device first to obtain a session token' : 'Simulated device submits this value using its own session'}
              >
                <span>Submit Reading</span>
              </button>
            </div>

            {/* Clean Data Table (No cramped nested borders) */}
            <table className="minimal-table">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Source</th>
                  <th>Temp</th>
                  <th>Session</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {readings.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', color: '#555', padding: '24px 0' }}>
                      No sensor telemetry admitted yet. Authenticate to submit data.
                    </td>
                  </tr>
                ) : (
                  readings.slice(0, 5).map(r => (
                    <tr key={r.id}>
                      <td className="font-mono" style={{ color: '#F5F5F5' }}>{r.device_id}</td>
                      <td><span className={badgeClassFor(r.is_simulated)}>{sourceLabelFor(r.is_simulated)}</span></td>
                      <td style={{ color: '#10B981', fontWeight: 500 }}>{r.temperature_celsius.toFixed(1)} °C</td>
                      <td className="font-mono" style={{ fontSize: '10px', color: '#666' }}>
                        {r.authenticated_session_id ? `${r.authenticated_session_id.slice(0, 10)}...` : '—'}
                      </td>
                      <td style={{ fontSize: '10px', color: '#555' }}>
                        {new Date(r.timestamp * 1000).toLocaleTimeString()}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Firmware Integrity Section */}
          <div style={{ borderTop: '1px solid #1A1A1A', paddingTop: '24px' }}>
            <div style={{ paddingBottom: '12px', marginBottom: '16px' }}>
              <div style={{ fontSize: '10px', letterSpacing: '0.14em', textTransform: 'uppercase', color: '#686868', marginBottom: '4px' }}>
                INTEGRITY ATTESTATION
              </div>
              <h2 style={{ fontSize: '18px', fontWeight: 600, color: '#F5F5F5' }}>
                Firmware Integrity
              </h2>
              <div style={{ fontSize: '12px', color: '#777', marginTop: '2px' }}>
                SHA-256 measurement verified against server policy
              </div>
            </div>

            <div style={{ marginBottom: '14px' }}>
              <div style={{ fontSize: '10px', color: '#555', textTransform: 'uppercase', marginBottom: '4px' }}>
                Approved Server Baseline (Reference)
              </div>
              <div className="code-inline" style={{ color: '#10B981' }}>
                {currentDevObj?.expected_firmware_hash || 'Loading...'}
              </div>
            </div>

            {/* Hardware Limitation Notice */}
            <div className="disclaimer-box" style={{ fontSize: '11px', padding: '12px 14px' }}>
              <AlertTriangle size={15} style={{ color: '#888', flexShrink: 0, marginTop: '1px' }} />
              <div>
                <strong style={{ color: '#CCC' }}>Firmware measurement:</strong> In this prototype the device reports its own SHA-256 firmware measurement in software. <strong>Planned:</strong> measurement from the Caliptra-derived SHA-512/384 accelerator in the ZedBoard's FPGA fabric.
              </div>
            </div>
          </div>

        </div>

      </div>

      {/* ================================================================= */}
      {/* LOWER SECTION: OPERATIONAL LOGS & AUDIT TELEMETRY                 */}
      {/* ================================================================= */}
      <div style={{ borderTop: '1px solid #1C1C1C', paddingTop: '32px' }}>
        
        {/* Header with Log Tab Switcher */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: '16px', marginBottom: '20px' }}>
          <div>
            <div style={{ fontSize: '10px', letterSpacing: '0.14em', textTransform: 'uppercase', color: '#686868', marginBottom: '4px' }}>
              AUDIT TRAIL
            </div>
            <h2 style={{ fontSize: '20px', fontWeight: 600, color: '#F5F5F5' }}>
              Operational Telemetry Logs
            </h2>
          </div>

          <div style={{ display: 'flex', gap: '6px', backgroundColor: '#090909', border: '1px solid #1E1E1E', padding: '3px', borderRadius: '9999px' }}>
            <button
              onClick={() => setActiveLogTab('events')}
              style={{
                background: activeLogTab === 'events' ? '#1F1F1F' : 'transparent',
                color: activeLogTab === 'events' ? '#F5F5F5' : '#777',
                border: 'none',
                borderRadius: '9999px',
                padding: '6px 14px',
                fontSize: '11px',
                fontWeight: 500,
                cursor: 'pointer',
                transition: 'all 0.15s ease'
              }}
            >
              Security Events ({events.length})
            </button>
            <button
              onClick={() => setActiveLogTab('history')}
              style={{
                background: activeLogTab === 'history' ? '#1F1F1F' : 'transparent',
                color: activeLogTab === 'history' ? '#F5F5F5' : '#777',
                border: 'none',
                borderRadius: '9999px',
                padding: '6px 14px',
                fontSize: '11px',
                fontWeight: 500,
                cursor: 'pointer',
                transition: 'all 0.15s ease'
              }}
            >
              Authentication History ({authHistory.length})
            </button>
          </div>
        </div>

        {/* Tab 1: Security Events */}
        {activeLogTab === 'events' && (
          <table className="minimal-table">
            <thead>
              <tr>
                <th>Event Type</th>
                <th>Severity</th>
                <th>Device ID</th>
                <th>Reason</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {events.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', color: '#555', padding: '32px 0' }}>
                    No security telemetry events logged yet.
                  </td>
                </tr>
              ) : (
                events.slice(0, 15).map(e => (
                  <tr key={e.id}>
                    <td className="font-mono" style={{ fontSize: '11px', color: '#F5F5F5' }}>{e.event_type}</td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span className={`status-dot ${e.severity === 'CRITICAL' ? 'status-dot-red' : e.severity === 'WARNING' ? 'status-dot-amber' : 'status-dot-green'}`} />
                        <span style={{ fontSize: '10px', color: e.severity === 'CRITICAL' ? '#EF4444' : e.severity === 'WARNING' ? '#F59E0B' : '#10B981', fontWeight: 500 }}>
                          {e.severity}
                        </span>
                      </div>
                    </td>
                    <td className="font-mono" style={{ fontSize: '11px', color: '#888' }}>
                      {e.device_id || '—'}
                    </td>
                    <td className="font-mono" style={{ fontSize: '10px', color: '#777' }}>
                      {e.reason_code || '—'}
                    </td>
                    <td style={{ fontSize: '10px', color: '#555' }}>
                      {new Date(e.timestamp * 1000).toLocaleTimeString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        )}

        {/* Tab 2: Authentication History */}
        {activeLogTab === 'history' && (
          <table className="minimal-table">
            <thead>
              <tr>
                <th>Device ID</th>
                <th>Outcome</th>
                <th>Firmware Check</th>
                <th>Reason</th>
                <th>Timestamp</th>
              </tr>
            </thead>
            <tbody>
              {authHistory.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', color: '#555', padding: '32px 0' }}>
                    No authentication attempts recorded yet.
                  </td>
                </tr>
              ) : (
                authHistory.slice(0, 15).map(h => (
                  <tr key={h.id}>
                    <td className="font-mono" style={{ fontSize: '11px', color: '#F5F5F5' }}>{h.device_id}</td>
                    <td>
                      <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <span className={`status-dot ${h.outcome === 'SUCCESS' ? 'status-dot-green' : 'status-dot-red'}`} />
                        <span style={{ fontSize: '10px', color: h.outcome === 'SUCCESS' ? '#10B981' : '#EF4444', fontWeight: 500 }}>
                          {h.outcome}
                        </span>
                      </div>
                    </td>
                    <td>
                      <span style={{ fontSize: '11px', color: h.firmware_verified ? '#10B981' : '#EF4444' }}>
                        {h.firmware_verified ? 'Verified' : 'Mismatch'}
                      </span>
                    </td>
                    <td className="font-mono" style={{ fontSize: '10px', color: '#777' }}>
                      {h.reason_code || '—'}
                    </td>
                    <td style={{ fontSize: '10px', color: '#555' }}>
                      {new Date(h.timestamp * 1000).toLocaleTimeString()}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        )}

      </div>

    </div>
  );
};
