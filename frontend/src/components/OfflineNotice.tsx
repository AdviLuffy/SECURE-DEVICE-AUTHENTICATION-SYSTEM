import React from 'react';
import { API_BASE } from '../api';
import { clock } from '../present';

interface Props {
  lastUpdated: number | null;
  large?: boolean;
}

/** Calm, non-alarming "backend not reachable" card. The page keeps polling by itself. */
export const OfflineNotice: React.FC<Props> = ({ lastUpdated, large = false }) => (
  <div className="calm-card" role="status" style={{ fontSize: large ? '18px' : '13px', padding: large ? '28px 32px' : '16px 20px' }}>
    <div style={{ display: 'flex', alignItems: 'center', gap: '10px', color: '#D4D4D4', fontWeight: 500 }}>
      <span className="status-dot status-dot-grey pulse-indicator" />
      Backend not reachable ({API_BASE ? API_BASE.replace(/^https?:\/\//, '') : '127.0.0.1:8000'})
    </div>
    <div style={{ color: '#8E8E8E', marginTop: '8px', lineHeight: 1.6 }}>
      Start it from the repository: <code className="code-inline">.\run_backend.bat</code>
      <br />
      This page reconnects by itself.{lastUpdated ? ` Last data: ${clock(lastUpdated)}` : ''}
    </div>
  </div>
);
