import React from 'react';
import type { LatestLogin } from '../types';
import { AWAITING_FIRMWARE_TEXT, clock, firmwareVerdict, shortHex } from '../present';

interface Props {
  login: LatestLogin | null;
  large?: boolean;
}

/** Expected vs last trusted (signature-verified) firmware measurement for the selected device. */
export const FirmwarePanel: React.FC<Props> = ({ login, large = false }) => {
  const trusted = login?.trusted_measurement ?? null;
  const attempt = login?.attempt ?? null;
  const verdict = firmwareVerdict(login);
  const unsignedLatest = attempt && !attempt.signature_verified && attempt.outcome !== 'SUCCESS';
  const valueSize = large ? '20px' : '13px';

  return (
    <div data-firmware-check={verdict}>
      <div className="label-eyebrow" style={{ marginBottom: '12px' }}>Firmware integrity</div>
      <div style={{ display: 'grid', gridTemplateColumns: 'auto 1fr', columnGap: '16px', rowGap: '8px', alignItems: 'baseline' }}>
        <span style={{ fontSize: '11px', color: '#666' }}>Expected</span>
        <span className="font-mono" title={login?.expected_measurement ?? ''} style={{ fontSize: valueSize, color: '#DDD' }}>
          {shortHex(login?.expected_measurement)}
        </span>
        <span style={{ fontSize: '11px', color: '#666' }}>Reported</span>
        <span className="font-mono" title={trusted?.value ?? ''} style={{ fontSize: valueSize, color: verdict === 'MISMATCH' ? '#EF4444' : '#DDD' }}>
          {trusted ? shortHex(trusted.value) : '—'}
          {trusted && <span style={{ fontFamily: 'inherit', fontSize: '11px', color: '#555', marginLeft: '10px' }}>{clock(trusted.timestamp)}</span>}
        </span>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginTop: '14px', flexWrap: 'wrap' }}>
        {verdict === 'AWAITING' ? (
          <span className="badge badge-inactive" style={large ? { fontSize: '14px', padding: '6px 14px' } : undefined}>{AWAITING_FIRMWARE_TEXT}</span>
        ) : (
          <span className={`badge ${verdict === 'MATCH' ? 'badge-verified' : 'badge-rejected'}`} style={large ? { fontSize: '14px', padding: '6px 14px' } : undefined}>
            {verdict}
          </span>
        )}
        <span style={{ fontSize: '11px', color: '#666' }}>{login?.expected_measurement_alg ?? 'SHA-384'} · signed by the device</span>
      </div>
      {unsignedLatest && (
        <div style={{ fontSize: '11px', color: '#888', marginTop: '10px', lineHeight: 1.5 }}>
          The latest login attempt failed its signature check, so the measurement it claimed is not shown.
        </div>
      )}
      {!large && login && (
        <div style={{ fontSize: '11px', color: '#555', marginTop: '12px', lineHeight: 1.6 }}>
          {login.is_simulated
            ? 'Simulated: the server-side simulator reports a SHA-384 computed in software.'
            : 'ZedBoard Prototype (verified on the board, Phase 2C): the measurement is computed by a Caliptra-derived SHA-384 accelerator in the FPGA and reported by the board firmware in its signed login. It is not a hardware-measured boot, and keys are held in software.'}
        </div>
      )}
    </div>
  );
};
