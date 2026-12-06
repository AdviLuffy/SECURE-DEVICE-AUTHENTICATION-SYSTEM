import React from 'react';
import { ShieldAlert, ShieldCheck } from 'lucide-react';
import type { Device, SecurityEvent } from '../types';
import type { Alert } from '../useDashboardData';
import { attackName, clock, reauthenticatedAfter } from '../present';
import { useNow } from '../useNow';

export const BANNER_S = 10;
/** A refused session-less reading gets longer, so a following re-login can be shown. */
export const BANNER_MISSING_SESSION_S = 16;

interface Props {
  alerts: Alert[];
  events: SecurityEvent[];
  devices: Device[];
  large?: boolean;
  /** 'fixed' floats under the top bar; 'inline' stays in the page flow. */
  placement?: 'fixed' | 'inline';
  /** Distance from the top of the window when fixed. */
  top?: string;
}

/** Red BLOCKED banner for the newest refusal seen since the page opened. */
export const BlockedBanner: React.FC<Props> = ({ alerts, events, devices, large = false, placement = 'fixed', top = '64px' }) => {
  const nowS = useNow(1000);
  const newest = alerts[0];
  if (!newest) return null;
  const e = newest.event;
  const ttl = e.reason_code === 'ERR_MISSING_SESSION_TOKEN' ? BANNER_MISSING_SESSION_S : BANNER_S;
  if (nowS - newest.seenAt / 1000 > ttl) return null;

  const name = attackName(e.event_type, e.reason_code) ?? { title: 'Request refused', detail: '' };
  const reauth = reauthenticatedAfter(e, events);
  const simulated = devices.find(d => d.device_id === e.device_id)?.is_simulated === true;
  const rgb = reauth ? '245, 158, 11' : '239, 68, 68';
  const fg = reauth ? '#FCD34D' : '#FCA5A5';
  const Icon = reauth ? ShieldCheck : ShieldAlert;

  return (
    <div
      role="alert"
      data-blocked-banner={e.reason_code ?? e.event_type}
      className="banner-in"
      style={{
        ...(placement === 'fixed'
          ? { position: 'fixed', top, left: '50%', transform: 'translateX(-50%)', zIndex: 950, width: 'min(920px, calc(100vw - 32px))' }
          : { width: '100%' }),
        display: 'flex', alignItems: 'center', gap: large ? '20px' : '14px',
        padding: large ? '20px 28px' : '14px 20px', borderRadius: '8px',
        backgroundColor: `rgba(${rgb}, 0.10)`, border: `1px solid rgba(${rgb}, 0.45)`,
        backdropFilter: 'blur(12px)', WebkitBackdropFilter: 'blur(12px)',
        boxShadow: '0 10px 40px rgba(0, 0, 0, 0.5)'
      }}
    >
      <Icon size={large ? 34 : 22} color={fg} style={{ flexShrink: 0 }} />
      <div style={{ minWidth: 0 }}>
        <div style={{ fontSize: large ? '26px' : '15px', color: '#F5F5F5', fontWeight: 600, lineHeight: 1.3 }}>
          <span style={{ color: fg, letterSpacing: '0.08em', marginRight: '10px' }}>BLOCKED</span>
          {name.title}
          {name.detail && <span style={{ color: '#BBB', fontWeight: 400 }}> — {name.detail}</span>}
          {reauth && <span style={{ color: '#10B981', fontWeight: 500 }}> — device re-authenticated</span>}
        </div>
        <div className="font-mono" style={{ fontSize: large ? '14px' : '11px', color: '#999', marginTop: '4px' }}>
          {e.device_id ?? 'unknown device'} · {e.reason_code ?? e.event_type} · {clock(e.timestamp)}
          {simulated && <span className="badge badge-simulated" style={{ marginLeft: '10px', fontFamily: 'inherit' }}>Simulated</span>}
        </div>
      </div>
    </div>
  );
};
