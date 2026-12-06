import React from 'react';
import type { Device, SensorReading } from '../types';
import { badgeClassFor, sourceLabelFor } from '../hardware';
import { celsiusOf, clock, recentDelta, windowPoints } from '../present';
import { LiveChart } from './LiveChart';

interface Props {
  device: Device | undefined;
  /** Accepted readings of this device, newest first. */
  readings: SensorReading[];
  nowS: number;
  large?: boolean;
}

/** Big live temperature from the latest ACCEPTED (signature-checked, stored) reading. */
export const TemperatureCard: React.FC<Props> = ({ device, readings, nowS, large = false }) => {
  const own = device ? readings.filter(r => r.device_id === device.device_id) : [];
  const latest = own[0] ?? null;
  const points = windowPoints(own, nowS, 300);
  const delta = recentDelta(points, 60);
  const ageS = latest ? Math.max(0, nowS - latest.timestamp) : null;

  return (
    <div data-temperature-card>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '16px', marginBottom: large ? '24px' : '18px' }}>
        <div>
          <div className="label-eyebrow" style={{ marginBottom: '8px' }}>Live temperature{device ? ` · ${device.device_id}` : ''}</div>
          {latest ? (
            <>
              <div style={{ display: 'flex', alignItems: 'baseline', gap: '14px' }}>
                <span data-temperature style={{ fontSize: large ? 'clamp(72px, 11vw, 140px)' : '56px', fontWeight: 700, letterSpacing: '-0.04em', lineHeight: 1, color: '#F5F5F5' }}>
                  {celsiusOf(latest).toFixed(1)}
                  <span style={{ fontSize: '0.4em', color: '#777', fontWeight: 500, marginLeft: '6px' }}>°C</span>
                </span>
                {delta !== null && Math.abs(delta) >= 0.05 && (
                  <span style={{ fontSize: large ? '22px' : '15px', color: delta > 0 ? '#F59E0B' : '#60A5FA', fontWeight: 500 }}>
                    {delta > 0 ? '▲' : '▼'} {Math.abs(delta).toFixed(1)} °C / min
                  </span>
                )}
              </div>
              <div style={{ fontSize: large ? '15px' : '12px', color: '#777', marginTop: '10px' }}>
                Signed reading accepted · seq {latest.seq ?? '—'} · {clock(latest.timestamp)}
                {ageS !== null && ageS > 30 && <span style={{ color: '#666' }}> ({Math.round(ageS)} s ago)</span>}
              </div>
            </>
          ) : (
            <div style={{ fontSize: large ? '28px' : '18px', color: '#666', padding: large ? '24px 0' : '12px 0' }}>
              Waiting for the first signed reading…
            </div>
          )}
        </div>
        {latest && <span className={badgeClassFor(latest.is_simulated)}>{sourceLabelFor(latest.is_simulated)}</span>}
      </div>
      <LiveChart points={points} nowS={nowS} height={large ? 220 : 150} />
    </div>
  );
};
