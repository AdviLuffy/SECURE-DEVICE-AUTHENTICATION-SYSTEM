import React, { useState } from 'react';
import {
  AlertTriangle,
  RotateCcw,
  XCircle,
  ArrowRight,
  Lock,
  Clock,
  Copy,
  ShieldOff,
  ChevronRight
} from 'lucide-react';
import { api } from '../api';
import type { VerificationResult, SensorReading } from '../types';
import { badgeClassFor, sourceLabelFor } from '../hardware';
import { outcomeOf, shorten } from '../demo';
import type { ProtocolRun } from '../demo';

interface Props {
  /** Called after each action so the dashboard refreshes at once. */
  onDone: () => void;
}

/** Collapsible lab tools for the server-side simulator (SIM-DEV-ZED-001, demo key).
 *  Everything in here is Simulated; its results are shown only inside this section. */
export const SimulatorLab: React.FC<Props> = ({ onDone }) => {
  const [open, setOpen] = useState(false);
  // Only the non-secret prefix of the simulated device's session; the token stays server-side.
  const [simSessionPrefix, setSimSessionPrefix] = useState<string>('');
  const [lastVerifyResult, setLastVerifyResult] = useState<VerificationResult | null>(null);
  // Real values from the last simulator run that exercised the auth protocol (live strip).
  const [lastRun, setLastRun] = useState<ProtocolRun | null>(null);

  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [actionMessage, setActionMessage] = useState<{ text: string; type: 'success' | 'error' | 'info' } | null>(null);
  const [manualTemp, setManualTemp] = useState<number>(24.5);

  // Simulator Scenario Trigger (all results come from the server-side simulator: Simulated)
  const handleRunScenario = async (scenarioName: string, label: string) => {
    setIsLoading(true);
    setActionMessage({ text: `Executing ${label} (Simulated)...`, type: 'info' });
    try {
      const res = await api.executeSimulatorScenario(scenarioName);
      const outcome = outcomeOf(label, res);

      if (outcome.run) {
        setLastRun(outcome.run);
        if (outcome.run.result) setLastVerifyResult(outcome.run.result);
      }
      // Only a successful honest auth gives the simulated device a session it keeps using.
      if (scenarioName === 'honest_auth' && res.verification_result?.authenticated && outcome.sessionPrefix) {
        setSimSessionPrefix(outcome.sessionPrefix);
      }

      if (outcome.ok) {
        setActionMessage({ text: `✓ ${label} (Simulated): accepted.`, type: 'success' });
      } else {
        setActionMessage({
          text: `✗ ${label} (Simulated): server rejected with ${outcome.reasonCode ?? 'no reason code returned'}.`,
          type: 'error'
        });
      }

      onDone();
    } catch (err: any) {
      setActionMessage({ text: `Execution failed: ${err.message}`, type: 'error' });
    } finally {
      setIsLoading(false);
    }
  };

  // Submit a reading: the simulated device sends it using the session it holds server-side.
  const handleSubmitReading = async () => {
    setIsLoading(true);
    try {
      const res = await api.executeSimulatorScenario('honest_sensor', manualTemp);
      if (res.status !== 'ACCEPTED' || !res.reading) {
        throw new Error(res.reason_code || 'no reason code returned');
      }
      if (res.session_token_prefix) setSimSessionPrefix(res.session_token_prefix);
      const reading: SensorReading = res.reading;
      setActionMessage({
        text: `✓ Telemetry Accepted (${sourceLabelFor(reading.is_simulated)}): ${reading.temperature_celsius}°C signed reading seq ${reading.seq} accepted (session ${reading.authenticated_session_id})`,
        type: 'success'
      });
    } catch (err: any) {
      setActionMessage({ text: `✗ Telemetry Rejected (Simulated): ${err.message}`, type: 'error' });
    } finally {
      onDone();
      setIsLoading(false);
    }
  };

  const runResult = lastRun?.result ?? null;
  const runSourceLabel = runResult?.is_simulated === false ? 'ZedBoard Prototype' : 'Simulated';

  return (
    <section data-simulator-lab={open ? 'open' : 'closed'} style={{ borderTop: '1px solid #1C1C1C', paddingTop: '24px', marginBottom: '40px' }}>
      <button
        onClick={() => setOpen(o => !o)}
        aria-expanded={open}
        className="lab-toggle"
      >
        <ChevronRight size={15} style={{ transform: open ? 'rotate(90deg)' : 'none', transition: 'transform 0.15s ease' }} />
        <span style={{ fontSize: '11px', letterSpacing: '0.14em', textTransform: 'uppercase', color: '#AAA', fontWeight: 600 }}>Simulator (lab tools)</span>
        <span className="badge badge-simulated">Simulated</span>
        <span style={{ fontSize: '12px', color: '#666' }}>server-side simulator, demo key, SIM-DEV-ZED-001</span>
      </button>

      {open && (
        <div style={{ marginTop: '24px' }}>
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

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(12, 1fr)', gap: '32px', marginBottom: '40px' }}>
        
            {/* PRIMARY AREA: Authentication Workflow & Attack Testing (7 cols) */}
            <div style={{ gridColumn: 'span 7' }}>
          
              {/* Authentication Workflow Header */}
              <div style={{ paddingBottom: '16px', borderBottom: '1px solid #1C1C1C', marginBottom: '24px' }}>
                <div style={{ fontSize: '11px', letterSpacing: '0.14em', textTransform: 'uppercase', color: '#686868', marginBottom: '6px' }}>
                  SIMULATED DEVICE
                </div>
                <h2 style={{ fontSize: '20px', fontWeight: 600, color: '#F5F5F5' }}>
                  Authentication Workflow
                </h2>
                <p style={{ fontSize: '13px', color: '#888', marginTop: '4px', lineHeight: 1.5 }}>
                  Single-use nonce → Ed25519-signed AUTH_V2 evidence (±30 s) → SHA-384 firmware check → session.
                </p>
              </div>

              {/* Live 4-step protocol view: lit from the REAL values of the last run */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
                <span style={{ fontSize: '10px', letterSpacing: '0.14em', textTransform: 'uppercase', color: '#686868' }}>
                  {lastRun ? `Last run: ${lastRun.label}` : 'No run yet'}
                </span>
                {lastRun && <span className={badgeClassFor(runResult?.is_simulated)}>{runSourceLabel}</span>}
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '10px', marginBottom: '24px' }}>
                {[
                  {
                    step: 'STEP 01', title: 'Nonce',
                    state: lastRun?.nonce ? 'done' : 'idle',
                    lines: [lastRun?.nonce ? shorten(lastRun.nonce) : '—']
                  },
                  {
                    step: 'STEP 02', title: 'Evidence',
                    state: lastRun?.evidence ? 'done' : 'idle',
                    lines: lastRun?.evidence
                      ? [`${lastRun.evidence.protocol_version} · ${lastRun.evidence.measurement_alg}`, `ts ${new Date(lastRun.evidence.timestamp * 1000).toLocaleTimeString()}`, `sig ${shorten(lastRun.evidence.signature)}`]
                      : ['—']
                  },
                  {
                    step: 'STEP 03', title: 'Verify',
                    state: runResult ? (runResult.authenticated ? 'done' : 'failed') : 'idle',
                    lines: runResult ? [runResult.authenticated ? 'VERIFIED' : 'REJECTED', runResult.reason_code ?? ''] : ['—']
                  },
                  {
                    step: 'STEP 04', title: 'Authorize',
                    state: runResult?.session_token_prefix ? 'done' : runResult ? 'failed' : 'idle',
                    lines: [runResult?.session_token_prefix ? `session ${runResult.session_token_prefix}` : runResult ? 'No session issued' : '—']
                  }
                ].map(item => {
                  const color = item.state === 'done' ? '#10B981' : item.state === 'failed' ? '#EF4444' : '#555';
                  return (
                    <div key={item.step} data-step={item.title} data-state={item.state}
                      style={{ padding: '10px 12px', borderLeft: `2px solid ${item.state === 'idle' ? '#242424' : color}` }}>
                      <div style={{ fontSize: '9px', letterSpacing: '0.1em', color, textTransform: 'uppercase' }}>{item.step}</div>
                      <div style={{ fontSize: '12px', color: '#DDD', fontWeight: 500 }}>{item.title}</div>
                      {item.lines.filter(Boolean).map(line => (
                        <div key={line} className="font-mono" style={{ fontSize: '10px', color: item.state === 'idle' ? '#555' : '#AAA', marginTop: '2px', wordBreak: 'break-all' }}>
                          {line}
                        </div>
                      ))}
                    </div>
                  );
                })}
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
                    onClick={() => handleRunScenario('unauthorized_sensor', 'Unauthorized Sensor')}
                    disabled={isLoading}
                    className="btn-test-control"
                  >
                    <Lock size={14} style={{ color: '#888', flexShrink: 0 }} />
                    <div>
                      <div style={{ color: '#E0E0E0' }}>Unauthorized Sensor</div>
                      <div style={{ fontSize: '10px', color: '#666' }}>Tests ERR_MISSING_SESSION_TOKEN</div>
                    </div>
                  </button>

                  <button
                    onClick={() => handleRunScenario('expired_session', 'Expired Session')}
                    disabled={isLoading}
                    className="btn-test-control"
                    title="Simulated: the simulator moves its own fresh session's expiry into the past instead of waiting 300 s"
                  >
                    <Clock size={14} style={{ color: '#888', flexShrink: 0 }} />
                    <div>
                      <div style={{ color: '#E0E0E0' }}>Expired Session</div>
                      <div style={{ fontSize: '10px', color: '#666' }}>Tests ERR_SESSION_EXPIRED</div>
                    </div>
                  </button>

                  <button
                    onClick={() => handleRunScenario('replayed_reading', 'Replayed Reading')}
                    disabled={isLoading}
                    className="btn-test-control"
                    title="Simulated: sends a valid signed reading, then the identical bytes again"
                  >
                    <Copy size={14} style={{ color: '#888', flexShrink: 0 }} />
                    <div>
                      <div style={{ color: '#E0E0E0' }}>Replayed Reading</div>
                      <div style={{ fontSize: '10px', color: '#666' }}>Tests ERR_SEQUENCE_REPLAYED</div>
                    </div>
                  </button>

                  <button
                    onClick={() => handleRunScenario('bad_telemetry_signature', 'Bad Telemetry Signature')}
                    disabled={isLoading}
                    className="btn-test-control"
                    title="Simulated: a signed reading with one signature byte changed"
                  >
                    <ShieldOff size={14} style={{ color: '#888', flexShrink: 0 }} />
                    <div>
                      <div style={{ color: '#E0E0E0' }}>Bad Telemetry Signature</div>
                      <div style={{ fontSize: '10px', color: '#666' }}>Tests ERR_INVALID_TELEMETRY_SIGNATURE</div>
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
                    SENSOR_V2: session token + Ed25519-signed reading + increasing seq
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
                    onClick={handleSubmitReading}
                    disabled={isLoading || !simSessionPrefix}
                    className="btn-pill-secondary"
                    style={{ flex: 1, padding: '9px 16px', fontSize: '12px' }}
                    title={!simSessionPrefix ? 'Must authenticate device first to obtain a session token' : 'Simulated device submits this value using its own session'}
                  >
                    <span>Submit Reading</span>
                  </button>
                </div>

              </div>

            </div>

          </div>
        </div>
      )}
    </section>
  );
};
