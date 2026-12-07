import React from 'react';
import type { DashboardData } from '../useDashboardData';
import { badgeClassFor } from '../hardware';
import { celsiusOf, clock, deviceStatus, toneColor } from '../present';

/** One card per registered device, real hardware first. Clicking a card selects it.
 *  The selected card shows the full login state from /latest-login; the others show
 *  only what the device list already says (last successful login). */
export const DeviceCards: React.FC<{ data: DashboardData }> = ({ data }) => {
  const { devices, selectedId, selectDevice, latestLogin, readings, lastUpdated } = data;
  const nowS = lastUpdated ?? 0; // status is only shown once a poll has finished
  const ordered = [...devices].sort((a, b) => Number(a.is_simulated) - Number(b.is_simulated));

  if (ordered.length === 0) {
    return (
      <div className="calm-card" style={{ padding: '18px 20px', marginBottom: '40px', fontSize: '13px', color: '#777' }}>
        No devices registered yet.
      </div>
    );
  }

  return (
    <div
      role="radiogroup"
      aria-label="Devices"
      style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(300px, 1fr))', gap: '12px', marginBottom: '40px' }}
    >
      {ordered.map(d => {
        const selected = d.device_id === selectedId;
        const status = selected && latestLogin?.device_id === d.device_id ? deviceStatus(latestLogin, nowS) : null;
        const latest = selected && readings.length > 0 && readings[0].device_id === d.device_id ? readings[0] : null;
        return (
          <button
            key={d.device_id}
            role="radio"
            aria-checked={selected}
            data-device-card={d.device_id}
            onClick={() => selectDevice(d.device_id)}
            className="device-card"
            style={{ borderColor: selected ? '#3A3A3A' : '#1A1A1A', backgroundColor: selected ? '#0D0D0D' : '#080808' }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <span className="font-mono" style={{ fontSize: '14px', color: '#F5F5F5', fontWeight: 600, whiteSpace: 'nowrap' }}>{d.device_id}</span>
              <span className={badgeClassFor(d.is_simulated)}>{d.hardware_label}</span>
            </div>
            <div style={{ fontSize: '11px', color: '#666', marginTop: '4px' }}>{d.name}</div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '4px 8px', marginTop: '12px', flexWrap: 'wrap' }}>
              {status ? (
                <>
                  <span className="status-dot" style={{ backgroundColor: toneColor(status.tone) }} />
                  <span style={{ fontSize: '13px', color: toneColor(status.tone), fontWeight: 500 }}>{status.text}</span>
                  <span style={{ fontSize: '11px', color: '#666' }}>{status.detail}</span>
                </>
              ) : (
                <span style={{ fontSize: '11px', color: '#666' }}>
                  {d.last_authenticated_at ? `Last login ${new Date(d.last_authenticated_at).toLocaleTimeString()}` : 'Never logged in'}
                  {d.status === 'REVOKED' ? ' · Revoked' : ''}
                </span>
              )}
            </div>
            {latest && (
              <div style={{ fontSize: '11px', color: '#777', marginTop: '6px' }}>
                Latest reading <span style={{ color: '#DDD' }}>{celsiusOf(latest).toFixed(2)} °C</span> at {clock(latest.timestamp)}
              </div>
            )}
          </button>
        );
      })}
    </div>
  );
};
