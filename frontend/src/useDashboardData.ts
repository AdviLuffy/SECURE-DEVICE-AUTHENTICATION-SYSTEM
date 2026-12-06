// One shared poller for the whole dashboard (replaces the separate 10 s loops in App and
// Command Center). Refreshes every 2.5 s so a live temperature change is visible quickly.

import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from './api';
import { defaultDevice, isBlocked } from './present';
import type {
  AuthHistoryRecord, BlockedSummary, Device, HealthStatus, LatestLogin, SecurityEvent, SensorReading
} from './types';

export const POLL_MS = 2500;
const STORAGE_KEY = 'sda.selectedDevice';

export interface Alert {
  event: SecurityEvent;
  /** Date.now() when the dashboard first saw this event. */
  seenAt: number;
}

export interface DashboardData {
  /** null until the first poll has finished. */
  online: boolean | null;
  lastUpdated: number | null;
  health: HealthStatus | null;
  devices: Device[];
  events: SecurityEvent[];
  history: AuthHistoryRecord[];
  /** Readings of the selected device, newest first. */
  readings: SensorReading[];
  latestLogin: LatestLogin | null;
  summary: BlockedSummary | null;
  selectedId: string | null;
  selectedDevice: Device | undefined;
  selectDevice: (id: string) => void;
  /** Refusals that arrived after the page opened, newest first. */
  alerts: Alert[];
  /** Unix seconds: the threat counter counts from here. */
  counterSince: number;
  resetCounter: () => void;
  refresh: () => void;
}

function readStoredDevice(): string | null {
  try { return window.localStorage.getItem(STORAGE_KEY); } catch { return null; }
}

function storeDevice(id: string): void {
  try { window.localStorage.setItem(STORAGE_KEY, id); } catch { /* per-viewer convenience only */ }
}

export function useDashboardData(initialDeviceId?: string | null): DashboardData {
  const [online, setOnline] = useState<boolean | null>(null);
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [history, setHistory] = useState<AuthHistoryRecord[]>([]);
  const [readings, setReadings] = useState<SensorReading[]>([]);
  const [latestLogin, setLatestLogin] = useState<LatestLogin | null>(null);
  const [summary, setSummary] = useState<BlockedSummary | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(initialDeviceId ?? null);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [counterSince, setCounterSince] = useState<number>(() => Date.now() / 1000);

  const selectedRef = useRef<string | null>(initialDeviceId ?? null);
  const sinceRef = useRef<number>(counterSince);
  const seenRef = useRef<Set<string> | null>(null); // null until the first events load
  const inFlight = useRef(false);

  const poll = useCallback(async () => {
    if (inFlight.current) return;
    inFlight.current = true;
    try {
      const [h, devList, evList, hist, sum] = await Promise.all([
        api.getHealth().catch(() => null),
        api.listDevices().catch(() => null),
        api.getSecurityEvents().catch(() => null),
        api.getAuthHistory().catch(() => null),
        api.getBlockedSummary(sinceRef.current).catch(() => null),
      ]);
      const isOnline = h !== null;
      setOnline(isOnline);
      if (!isOnline) return; // keep the last known data on screen (shown dimmed)

      setHealth(h);
      if (devList) setDevices(devList);
      if (hist) setHistory(hist);
      if (sum) setSummary(sum);

      if (evList) {
        setEvents(evList);
        if (seenRef.current === null) {
          seenRef.current = new Set(evList.map(e => e.id)); // history: no banners for it
        } else {
          const seen = seenRef.current;
          const fresh = evList.filter(e => !seen.has(e.id));
          fresh.forEach(e => seen.add(e.id));
          const blocked = fresh.filter(isBlocked).sort((a, b) => b.timestamp - a.timestamp);
          if (blocked.length > 0) {
            const now = Date.now();
            setAlerts(prev => [...blocked.map(event => ({ event, seenAt: now })), ...prev].slice(0, 8));
          }
        }
      }

      // Pick the device: requested -> remembered -> first non-simulated -> first.
      let id = selectedRef.current;
      if (devList && (!id || !devList.some(d => d.device_id === id))) {
        const stored = readStoredDevice();
        id = (stored && devList.some(d => d.device_id === stored)) ? stored : (defaultDevice(devList)?.device_id ?? null);
        selectedRef.current = id;
        setSelectedId(id);
      }
      if (id) {
        const [rd, ll] = await Promise.all([
          api.getSensorReadings(id, 100).catch(() => null),
          api.getLatestLogin(id).catch(() => null),
        ]);
        if (selectedRef.current === id) { // ignore late answers after a device switch
          if (rd) setReadings(rd);
          setLatestLogin(ll);
        }
      }
      setLastUpdated(Date.now() / 1000);
    } finally {
      inFlight.current = false;
    }
  }, []);

  useEffect(() => {
    const first = setTimeout(poll, 0);
    const timer = setInterval(poll, POLL_MS);
    return () => { clearTimeout(first); clearInterval(timer); };
  }, [poll]);

  const selectDevice = useCallback((id: string) => {
    selectedRef.current = id;
    storeDevice(id);
    setSelectedId(id);
    setReadings([]);
    setLatestLogin(null);
    void poll();
  }, [poll]);

  const resetCounter = useCallback(() => {
    const now = Date.now() / 1000;
    sinceRef.current = now;
    setCounterSince(now);
    setSummary(null);
    void poll();
  }, [poll]);

  const refresh = useCallback(() => { void poll(); }, [poll]);

  return {
    online, lastUpdated, health, devices, events, history, readings, latestLogin, summary,
    selectedId, selectedDevice: devices.find(d => d.device_id === selectedId),
    selectDevice, alerts, counterSince, resetCounter, refresh,
  };
}
