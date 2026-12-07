import React, { useEffect } from 'react';
import { Maximize, X } from 'lucide-react';
import type { DashboardData } from '../useDashboardData';
import type { SecurityEvent } from '../types';
import { AWAITING_FIRMWARE_TEXT, attackName, clock, deviceStatus, firmwareVerdict, toneColor } from '../present';
import { useNow } from '../useNow';
import { BlockedBanner } from './BlockedBanner';
import { DeviceSwitcher } from './DeviceSwitcher';
import { FirmwarePanel } from './FirmwarePanel';
import { LoginStrip } from './LoginStrip';
import { OfflineNotice } from './OfflineNotice';
import { TemperatureCard } from './TemperatureCard';
import { ThreatCounter } from './ThreatCounter';

interface Props {
  data: DashboardData;
  onExit: () => void;
}

function toggleFullscreen(): void {
  if (document.fullscreenElement) void document.exitFullscreen().catch(() => undefined);
  else void document.documentElement.requestFullscreen?.().catch(() => undefined);
}

/** One plain line for the "latest events" ticker, or null for noise (e.g. challenge issued). */
function eventLine(e: SecurityEvent): { text: string; color: string } | null {
  const blocked = attackName(e.event_type, e.reason_code);
  if (blocked) return { text: `BLOCKED ${blocked.title}`, color: '#FCA5A5' };
  if (e.event_type === 'SESSIONS_REVOKED_FIRMWARE_MISMATCH') return { text: 'Sessions revoked: firmware mismatch', color: '#FCA5A5' };
  if (e.event_type === 'VERIFY_SUCCESS') return { text: 'Login accepted', color: '#6EE7B7' };
  if (e.event_type === 'SENSOR_RECORDED') return { text: 'Signed reading accepted', color: '#A3A3A3' };
  return null;
}

const Pill: React.FC<{ color: string; label: string; value: string }> = ({ color, label, value }) => (
  <div style={{ display: 'flex', alignItems: 'center', gap: '10px', padding: '10px 18px', borderRadius: '9999px', border: '1px solid #222', backgroundColor: '#0A0A0A' }}>
    <span style={{ width: '10px', height: '10px', borderRadius: '50%', backgroundColor: color }} />
    <span className="label-eyebrow" style={{ fontSize: '11px' }}>{label}</span>
    <span style={{ fontSize: '17px', fontWeight: 600, color }}>{value}</span>
  </div>
);

/** Full-screen, large-type view for a projector: #present (optionally ?device=ID). */
export const PresentationMode: React.FC<Props> = ({ data, onExit }) => {
  const nowS = useNow(1000);
  const { online, devices, selectedDevice, latestLogin, readings, events } = data;

  useEffect(() => { window.scrollTo(0, 0); }, []);

  useEffect(() => {
    const onKey = (ev: KeyboardEvent) => {
      if (ev.target instanceof HTMLSelectElement || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      if (ev.key === 'Escape' && !document.fullscreenElement) onExit();
      else if (ev.key === 'f' || ev.key === 'F') toggleFullscreen();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onExit]);

  const login = latestLogin && latestLogin.device_id === selectedDevice?.device_id ? latestLogin : null;
  const status = login ? deviceStatus(login, nowS) : null;
  const fw = login ? firmwareVerdict(login) : null;
  const ticker = events
    .map(e => ({ e, line: eventLine(e) }))
    .filter((x): x is { e: SecurityEvent; line: { text: string; color: string } } => x.line !== null)
    .slice(0, 6);

  return (
    <div data-presentation style={{ minHeight: '100vh', backgroundColor: '#050505', color: '#F5F5F5', padding: '36px 56px 48px', display: 'flex', flexDirection: 'column', gap: '36px' }}>
      <BlockedBanner alerts={data.alerts} events={events} devices={devices} large top="24px" />

      {/* Header: device, status, firmware verdict */}
      <header style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: '24px', flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '18px', flexWrap: 'wrap' }}>
          <span style={{ fontSize: '13px', fontWeight: 700, letterSpacing: '0.14em', textTransform: 'uppercase', color: '#777' }}>Device Auth</span>
          <DeviceSwitcher devices={devices} selectedId={data.selectedId} onSelect={data.selectDevice} large />
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
          <div className={online === false ? 'is-stale' : ''} style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap' }}>
          {status && <Pill color={toneColor(status.tone)} label="Status" value={status.text} />}
          {fw && <Pill color={fw === 'MATCH' ? '#10B981' : fw === 'MISMATCH' ? '#EF4444' : '#777'} label="Firmware"
            value={fw === 'AWAITING' ? AWAITING_FIRMWARE_TEXT : fw} />}
          </div>
          <button onClick={toggleFullscreen} className="dock-item" title="Full screen (F)" aria-label="Full screen"><Maximize size={16} /></button>
          <button onClick={onExit} className="dock-item" title="Leave presentation mode (Esc)" aria-label="Leave presentation mode"><X size={16} /></button>
        </div>
      </header>

      {online === false && <OfflineNotice lastUpdated={data.lastUpdated} large />}

      {devices.length === 0 && online === false ? null : devices.length === 0 ? (
        <div className="calm-card" style={{ flex: 1, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', gap: '14px', padding: '64px' }} data-waiting>
          <span className="status-dot status-dot-grey pulse-indicator" style={{ width: '12px', height: '12px' }} />
          <div style={{ fontSize: '30px', color: '#BBB' }}>{online === null ? 'Connecting…' : 'Waiting for a device'}</div>
          <div style={{ fontSize: '16px', color: '#666' }}>{online === null ? 'Contacting the verifier.' : 'No device is registered yet. It will appear here by itself.'}</div>
        </div>
      ) : (
        <div className={online === false ? 'is-stale' : ''} style={{ display: 'flex', flexDirection: 'column', gap: '36px', flex: 1 }}>
          {selectedDevice && (
            <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '-20px' }}>
              <span style={{ fontSize: '15px', color: '#777' }}>{selectedDevice.name}</span>
            </div>
          )}

          <section className="calm-card" style={{ padding: '32px 36px' }}>
            <TemperatureCard device={selectedDevice} readings={readings} nowS={data.lastUpdated ?? nowS} large />
          </section>

          <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 7fr) minmax(0, 5fr)', gap: '48px' }}>
            <LoginStrip login={login} nowS={nowS} large />
            <FirmwarePanel login={login} large />
          </div>

          <section style={{ borderTop: '1px solid #1A1A1A', paddingTop: '28px' }}>
            <ThreatCounter summary={data.summary} counterSince={data.counterSince} onReset={data.resetCounter} large />
          </section>

          <section style={{ display: 'flex', gap: '28px', alignItems: 'baseline', flexWrap: 'wrap' }}>
            <span className="label-eyebrow" style={{ fontSize: '12px' }}>Latest events</span>
            {ticker.length === 0 ? (
              <span style={{ fontSize: '15px', color: '#555' }}>Nothing yet</span>
            ) : ticker.map(({ e, line }) => (
              <span key={e.id} style={{ fontSize: '15px', color: '#666', whiteSpace: 'nowrap' }}>
                <span className="font-mono">{clock(e.timestamp)}</span>{' '}
                <span style={{ color: line.color }}>{line.text}</span>
                {e.device_id && e.device_id !== selectedDevice?.device_id && <span> · {e.device_id}</span>}
              </span>
            ))}
          </section>
        </div>
      )}

      <footer style={{ fontSize: '12px', color: '#444', display: 'flex', justifyContent: 'space-between' }}>
        <span>Esc leaves · F full screen</span>
        <span>{data.lastUpdated ? `updated ${clock(data.lastUpdated)}` : ''}</span>
      </footer>
    </div>
  );
};
