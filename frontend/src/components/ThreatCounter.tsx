import React from 'react';
import type { BlockedSummary } from '../types';
import { clock, groupCounts } from '../present';

interface Props {
  summary: BlockedSummary | null;
  counterSince: number;
  onReset: () => void;
  large?: boolean;
}

/** Refused requests since the page opened (or the last Reset), grouped in plain words. */
export const ThreatCounter: React.FC<Props> = ({ summary, counterSince, onReset, large = false }) => {
  const groups = summary ? groupCounts(summary.counts) : [];
  const total = summary?.total ?? 0;
  return (
    <div data-threat-counter={total} style={{ display: 'flex', alignItems: 'center', gap: large ? '28px' : '18px', flexWrap: 'wrap' }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: '10px' }}>
        <span style={{ fontSize: large ? '48px' : '28px', fontWeight: 700, color: total > 0 ? '#EF4444' : '#F5F5F5', lineHeight: 1 }}>{total}</span>
        <span className="label-eyebrow" style={{ fontSize: large ? '12px' : '10px' }}>
          threats blocked since {clock(counterSince)}
        </span>
      </div>
      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap', flex: 1 }}>
        {groups.length === 0 ? (
          <span style={{ fontSize: large ? '15px' : '12px', color: '#555' }}>None yet</span>
        ) : groups.map(g => (
          <span key={g.title} data-threat={g.title} className="threat-chip" style={large ? { fontSize: '15px', padding: '6px 14px' } : undefined}>
            <span style={{ color: '#F5F5F5', fontWeight: 600 }}>{g.count}</span> {g.title}
          </span>
        ))}
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: '12px', fontSize: large ? '13px' : '11px' }}>
        <span style={{ color: '#555' }}>all-time: {summary?.all_time_total ?? '—'}</span>
        <button onClick={onReset} className="link-button" title="Count from now (does not delete anything)">Reset</button>
      </div>
    </div>
  );
};
