import React from 'react';
import type { TempPoint } from '../present';

interface Props {
  points: TempPoint[];
  /** Right edge of the window (unix seconds). */
  nowS: number;
  windowS?: number;
  height?: number;
}

const W = 1000; // viewBox width; the SVG stretches to its container

/** Hand-written SVG line chart (no chart library). Labels are HTML so they never stretch. */
export const LiveChart: React.FC<Props> = ({ points, nowS, windowS = 300, height = 160 }) => {
  const t0 = nowS - windowS;
  let lo = Math.min(...points.map(p => p.c));
  let hi = Math.max(...points.map(p => p.c));
  if (!Number.isFinite(lo)) { lo = 20; hi = 30; }
  if (hi - lo < 2) { const mid = (hi + lo) / 2; lo = mid - 1; hi = mid + 1; }
  const pad = (hi - lo) * 0.12;
  lo -= pad; hi += pad;

  const x = (t: number) => Math.max(0, Math.min(W, ((t - t0) / windowS) * W));
  const y = (c: number) => height - ((c - lo) / (hi - lo)) * height;
  const line = points.map(p => `${x(p.t).toFixed(1)},${y(p.c).toFixed(1)}`).join(' ');
  const last = points[points.length - 1];

  return (
    <div style={{ position: 'relative' }} data-chart-points={points.length}>
      <div style={{ display: 'flex', gap: '10px' }}>
        <div className="font-mono" style={{ display: 'flex', flexDirection: 'column', justifyContent: 'space-between', fontSize: '10px', color: '#555', height, textAlign: 'right', minWidth: '34px' }}>
          <span>{hi.toFixed(1)}°</span>
          <span>{((hi + lo) / 2).toFixed(1)}°</span>
          <span>{lo.toFixed(1)}°</span>
        </div>
        <svg
          viewBox={`0 0 ${W} ${height}`}
          preserveAspectRatio="none"
          role="img"
          aria-label={`Temperature over the last ${Math.round(windowS / 60)} minutes`}
          style={{ flex: 1, height, display: 'block', overflow: 'visible' }}
        >
          {[0, 0.5, 1].map(f => (
            <line key={f} x1={0} x2={W} y1={f * height} y2={f * height} stroke="#1A1A1A" strokeWidth={1} vectorEffect="non-scaling-stroke" />
          ))}
          {points.length > 1 && (
            <polyline points={line} fill="none" stroke="#10B981" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
          )}
          {last && (
            <line x1={x(last.t)} x2={x(last.t)} y1={y(last.c)} y2={y(last.c)} stroke="#10B981" strokeWidth={8} strokeLinecap="round" vectorEffect="non-scaling-stroke" />
          )}
        </svg>
      </div>
      <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '10px', color: '#555', marginTop: '6px', paddingLeft: '44px' }}>
        <span>−{Math.round(windowS / 60)} min</span>
        <span>now</span>
      </div>
      {points.length === 0 && (
        <div style={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '12px', color: '#555', paddingLeft: '44px' }}>
          No accepted readings in the last {Math.round(windowS / 60)} minutes
        </div>
      )}
    </div>
  );
};
