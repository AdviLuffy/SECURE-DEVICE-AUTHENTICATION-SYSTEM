import React, { useState } from 'react';
import { badgeClassFor, sourceLabelFor } from '../hardware';
import type { DashboardData } from '../useDashboardData';
import { OfflineNotice } from './OfflineNotice';
import { DeviceCards } from './DeviceCards';
import { DeviceSwitcher } from './DeviceSwitcher';
import { TemperatureCard } from './TemperatureCard';
import { FirmwarePanel } from './FirmwarePanel';
import { LoginStrip } from './LoginStrip';
import { BlockedBanner } from './BlockedBanner';
import { ThreatCounter } from './ThreatCounter';
import { SimulatorLab } from './SimulatorLab';
import { attackName, clock, reasonTitle } from '../present';

interface CommandCenterProps {
  /** Which dock view to show: the authentication workflow or the security audit trail. */
  view?: 'auth' | 'security';
  /** Shared, polled dashboard state (useDashboardData). */
  data: DashboardData;
}

export const CommandCenter: React.FC<CommandCenterProps> = ({ view = 'auth', data }) => {
  const { events, history: authHistory, readings, online, lastUpdated, selectedDevice } = data;

  const [activeLogTab, setActiveLogTab] = useState<'events' | 'history'>('events');

  return (
    <div style={{ maxWidth: '1200px', margin: '0 auto', padding: '40px 24px 150px' }}>
      
      {/* ================================================================= */}
      {/* EDITORIAL PAGE INTRODUCTION (Matches Homepage Style)              */}
      {/* ================================================================= */}
      <div style={{ marginBottom: '40px' }}>
        
        {/* Section Eyebrow */}
        <div style={{ marginBottom: '12px', display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
          <div>
            <span className="section-num">{view === 'security' ? 'SECURITY OPERATIONS / 02' : 'SECURITY OPERATIONS / 01'}</span>
            <div className="accent-line-left" />
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '18px', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
          <DeviceSwitcher devices={data.devices} selectedId={data.selectedId} onSelect={data.selectDevice} />
          <span data-updated style={{ display: 'inline-flex', alignItems: 'center', gap: '6px', fontSize: '11px', color: '#666' }}>
            <span className={`status-dot ${online === false ? 'status-dot-amber' : online ? 'status-dot-green' : 'status-dot-grey'}`} />
            {lastUpdated ? `updated ${clock(lastUpdated)}` : 'connecting…'}
          </span>
          </div>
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
          {view === 'security' ? 'Security Events' : 'Command Center'}
        </h1>

        {/* Supporting Copy */}
        <p style={{ fontSize: '15px', color: '#8E8E8E', margin: 0, maxWidth: '640px', lineHeight: 1.6 }}>
          {view === 'security'
            ? 'Audit trail of security events and authentication attempts.'
            : 'Device identity, firmware integrity, and sensor access.'}
        </p>
      </div>

      {online === false && (
        <div style={{ marginBottom: '28px' }}><OfflineNotice lastUpdated={lastUpdated} /></div>
      )}

      <BlockedBanner alerts={data.alerts} events={events} devices={data.devices} />

      <div className={online === false ? 'is-stale' : ''}>
      <DeviceCards data={data} />

      <section className="calm-card" style={{ padding: '18px 24px', marginBottom: '40px' }}>
        <ThreatCounter summary={data.summary} counterSince={data.counterSince} onReset={data.resetCounter} />
      </section>

      {view !== 'security' && (
        <section className="calm-card" style={{ padding: '24px 28px', marginBottom: '40px' }}>
          <TemperatureCard device={selectedDevice} readings={readings} nowS={lastUpdated ?? 0} />
        </section>
      )}

      {view !== 'security' && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(12, 1fr)', gap: '32px', marginBottom: '48px' }}>
          <section style={{ gridColumn: 'span 7' }}>
            <LoginStrip login={data.latestLogin} nowS={lastUpdated ?? 0} />
          </section>
          <section style={{ gridColumn: 'span 5' }}>
            <FirmwarePanel login={data.latestLogin} />
          </section>
        </div>
      )}

      {view !== 'security' && (
        <section style={{ marginBottom: '48px' }}>
          <div className="label-eyebrow" style={{ marginBottom: '12px' }}>
            Accepted readings{selectedDevice ? ` · ${selectedDevice.device_id}` : ''}
          </div>
            {/* Clean Data Table (No cramped nested borders) */}
            <table className="minimal-table">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>Source</th>
                  <th>Temp</th>
                  <th>Seq</th>
                  <th>Session</th>
                  <th>Time</th>
                </tr>
              </thead>
              <tbody>
                {readings.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ textAlign: 'center', color: '#555', padding: '24px 0' }}>
                      No accepted readings for this device yet.
                    </td>
                  </tr>
                ) : (
                  readings.slice(0, 8).map(r => (
                    <tr key={r.id}>
                      <td className="font-mono" style={{ color: '#F5F5F5', whiteSpace: 'nowrap' }}>{r.device_id}</td>
                      <td><span className={badgeClassFor(r.is_simulated)}>{sourceLabelFor(r.is_simulated)}</span></td>
                      <td style={{ color: '#10B981', fontWeight: 500 }}>
                        {r.temperature_centi_c !== null ? (r.temperature_centi_c / 100).toFixed(2) : r.temperature_celsius.toFixed(1)} °C
                      </td>
                      <td className="font-mono" style={{ fontSize: '10px', color: '#888' }}>{r.seq ?? '—'}</td>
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
        </section>
      )}

      {view !== 'security' && <SimulatorLab onDone={data.refresh} />}

      {/* ================================================================= */}
      {/* LOWER SECTION: OPERATIONAL LOGS & AUDIT TELEMETRY                 */}
      {/* ================================================================= */}
      {view === 'security' && (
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
                events.map(e => (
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
                    <td style={{ fontSize: '11px', color: '#777' }}>
                      {(() => {
                        const name = attackName(e.event_type, e.reason_code);
                        return (
                          <>
                            {name && <div style={{ color: '#FCA5A5', fontWeight: 500 }}>{name.title}</div>}
                            <div className="font-mono" style={{ fontSize: '10px' }}>{e.reason_code || '—'}</div>
                          </>
                        );
                      })()}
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
                authHistory.map(h => (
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
                      {/* The firmware is only compared after the signature and timestamp checks pass. */}
                      {h.firmware_verified ? (
                        <span style={{ fontSize: '11px', color: '#10B981' }}>Verified</span>
                      ) : h.reason_code === 'ERR_FIRMWARE_MISMATCH' ? (
                        <span style={{ fontSize: '11px', color: '#EF4444' }}>Mismatch</span>
                      ) : (
                        <span style={{ fontSize: '11px', color: '#666' }}>Not checked</span>
                      )}
                    </td>
                    <td style={{ fontSize: '11px', color: '#777' }}>
                      {reasonTitle(h.reason_code) && (
                        <div style={{ color: '#FCA5A5', fontWeight: 500 }}>{reasonTitle(h.reason_code)}</div>
                      )}
                      <div className="font-mono" style={{ fontSize: '10px' }}>{h.reason_code || '—'}</div>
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
      )}
      </div>

    </div>
  );
};
