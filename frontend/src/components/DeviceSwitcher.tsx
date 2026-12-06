import React from 'react';
import { ChevronDown } from 'lucide-react';
import type { Device } from '../types';
import { badgeClassFor } from '../hardware';

interface Props {
  devices: Device[];
  selectedId: string | null;
  onSelect: (id: string) => void;
  /** Larger type for presentation mode. */
  large?: boolean;
}

/** Small pill device picker; the label next to it comes from the backend (hardware_label). */
export const DeviceSwitcher: React.FC<Props> = ({ devices, selectedId, onSelect, large = false }) => {
  const selected = devices.find(d => d.device_id === selectedId);
  return (
    <div style={{ display: 'inline-flex', alignItems: 'center', gap: '10px' }}>
      <label style={{ position: 'relative', display: 'inline-flex', alignItems: 'center' }}>
        <span className="sr-only">Device</span>
        <select
          aria-label="Device"
          value={selectedId ?? ''}
          onChange={e => onSelect(e.target.value)}
          disabled={devices.length === 0}
          className="font-mono device-select"
          style={{ fontSize: large ? '15px' : '12px', padding: large ? '8px 34px 8px 16px' : '6px 30px 6px 14px' }}
        >
          {devices.length === 0 && <option value="">No devices</option>}
          {devices.map(d => (
            <option key={d.device_id} value={d.device_id}>{d.device_id}</option>
          ))}
        </select>
        <ChevronDown size={13} style={{ position: 'absolute', right: '12px', color: '#777', pointerEvents: 'none' }} />
      </label>
      {selected && <span className={badgeClassFor(selected.is_simulated)}>{selected.hardware_label}</span>}
    </div>
  );
};
