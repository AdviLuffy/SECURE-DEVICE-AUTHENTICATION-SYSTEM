import React from 'react';
import type { LatestLogin } from '../types';
import { clock, countdown, reasonTitle } from '../present';

type StepState = 'done' | 'failed' | 'pending' | 'idle';

interface Props {
  login: LatestLogin | null;
  nowS: number;
  large?: boolean;
}

/** Nonce -> Evidence -> Verify -> Session, from the device's real latest login. */
export const LoginStrip: React.FC<Props> = ({ login, nowS, large = false }) => {
  const ch = login?.challenge ?? null;
  const at = login?.attempt ?? null;
  const ss = login?.session ?? null;
  const ok = at?.outcome === 'SUCCESS';
  // The session belongs to this login only if it was created at (or after) the attempt.
  const ownSession = ok && ss && ss.created_at >= at.timestamp - 2 ? ss : null;

  const steps: { title: string; state: StepState; lines: string[] }[] = [
    {
      title: 'Nonce',
      state: ch ? (ch.used ? 'done' : ch.expires_at > nowS ? 'pending' : 'failed') : 'idle',
      lines: ch ? [`${ch.nonce_prefix}…`, `issued ${clock(ch.issued_at)}`] : ['—'],
    },
    {
      title: 'Evidence',
      state: at ? 'done' : 'idle',
      lines: at ? ['AUTH_V2 · SHA-384', `signed ${clock(at.timestamp)}`] : ['—'],
    },
    {
      title: 'Verify',
      state: at ? (ok ? 'done' : 'failed') : 'idle',
      lines: at
        ? ok
          ? ['VERIFIED', 'signature ok · firmware ok']
          : ['REJECTED', reasonTitle(at.reason_code) ?? '', at.reason_code ?? '']
        : ['—'],
    },
    {
      title: 'Session',
      state: ownSession ? (ownSession.active && ownSession.expires_at > nowS ? 'done' : 'pending') : at ? (ok ? 'pending' : 'failed') : 'idle',
      lines: ownSession
        ? [
            ownSession.token_prefix,
            ownSession.active && ownSession.expires_at > nowS ? `expires in ${countdown(ownSession.expires_at - nowS)}` : ownSession.revoked ? 'revoked' : 'expired',
            `last seq ${ownSession.last_seq}`,
          ]
        : at && !ok ? ['No session issued'] : ['—'],
    },
  ];

  return (
    <div>
      <div className="label-eyebrow" style={{ marginBottom: '12px' }}>
        Latest login{login ? ` · ${login.device_id}` : ''}
      </div>
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '10px' }}>
        {steps.map((s, i) => {
          const color = s.state === 'done' ? '#10B981' : s.state === 'failed' ? '#EF4444' : s.state === 'pending' ? '#F59E0B' : '#555';
          return (
            <div key={s.title} data-step={s.title} data-state={s.state}
              style={{ padding: large ? '12px 16px' : '10px 12px', borderLeft: `2px solid ${s.state === 'idle' ? '#242424' : color}` }}>
              <div style={{ fontSize: large ? '11px' : '9px', letterSpacing: '0.1em', color, textTransform: 'uppercase' }}>{`Step 0${i + 1}`}</div>
              <div style={{ fontSize: large ? '17px' : '12px', color: '#DDD', fontWeight: 500 }}>{s.title}</div>
              {s.lines.filter(Boolean).map(line => (
                <div key={line} className="font-mono" style={{ fontSize: large ? '13px' : '10px', color: s.state === 'idle' ? '#555' : '#AAA', marginTop: '2px', overflowWrap: 'anywhere' }}>
                  {line}
                </div>
              ))}
            </div>
          );
        })}
      </div>
    </div>
  );
};
