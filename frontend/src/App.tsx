import React, { useState, useEffect } from 'react';
import {
  Home,
  Activity,
  Key,
  Shield,
  Layers,
  Cpu
} from 'lucide-react';
import { LandingPage } from './components/LandingPage';
import { CommandCenter } from './components/CommandCenter';
import { api } from './api';
import type { Device, HealthStatus, SecurityEvent } from './types';

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<'landing' | 'command'>('landing');
  const [activeDockSection, setActiveDockSection] = useState<'home' | 'overview' | 'auth' | 'security' | 'architecture'>('home');
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const [devices, setDevices] = useState<Device[]>([]);
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [isOnline, setIsOnline] = useState<boolean>(false);

  // Poll backend health & status
  useEffect(() => {
    const fetchGlobalState = async () => {
      try {
        const [h, devList, evList] = await Promise.all([
          api.getHealth().catch(() => null),
          api.listDevices().catch(() => []),
          api.getSecurityEvents().catch(() => [])
        ]);

        if (h) {
          setHealth(h);
          setIsOnline(true);
        } else {
          setIsOnline(false);
        }
        setDevices(devList);
        setEvents(evList);
      } catch {
        setIsOnline(false);
      }
    };

    fetchGlobalState();
    const interval = setInterval(fetchGlobalState, 10000);
    return () => clearInterval(interval);
  }, []);

  // Smooth navigation helper
  const navigateTo = (view: 'landing' | 'command', sectionId?: string, dockItem?: 'home' | 'overview' | 'auth' | 'security' | 'architecture') => {
    setActiveView(view);
    if (dockItem) {
      setActiveDockSection(dockItem);
    }

    if (view === 'landing' && sectionId) {
      setTimeout(() => {
        const el = document.getElementById(sectionId);
        if (el) {
          el.scrollIntoView({ behavior: 'smooth' });
        }
      }, 50);
    } else {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column', backgroundColor: '#050505', color: '#F5F5F5' }}>
      
      {/* ================================================================= */}
      {/* MINIMAL TOP BAR                                                   */}
      {/* ================================================================= */}
      <header
        style={{
          position: 'sticky',
          top: 0,
          zIndex: 900,
          backgroundColor: 'rgba(5, 5, 5, 0.85)',
          backdropFilter: 'blur(16px)',
          WebkitBackdropFilter: 'blur(16px)',
          borderBottom: '1px solid #141414',
          padding: '16px 28px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center'
        }}
      >
        {/* Left: Small, elegant wordmark */}
        <div
          onClick={() => navigateTo('landing', 'hero', 'home')}
          style={{ cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '8px' }}
        >
          <span
            style={{
              fontSize: '13px',
              fontWeight: 700,
              letterSpacing: '0.14em',
              textTransform: 'uppercase',
              color: '#F5F5F5'
            }}
          >
            DEVICE AUTH
          </span>
        </div>

        {/* Right: Small, unobtrusive status pills (inspired by ALIBI) */}
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          
          {/* Live API status indicator */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '4px 10px',
              borderRadius: '9999px',
              backgroundColor: isOnline ? 'rgba(16, 185, 129, 0.06)' : 'rgba(239, 68, 68, 0.06)',
              border: `1px solid ${isOnline ? 'rgba(16, 185, 129, 0.2)' : 'rgba(239, 68, 68, 0.2)'}`,
              fontSize: '10px',
              fontWeight: 600,
              letterSpacing: '0.08em',
              textTransform: 'uppercase',
              color: isOnline ? '#10B981' : '#EF4444'
            }}
          >
            <span
              style={{
                width: '5px',
                height: '5px',
                borderRadius: '50%',
                backgroundColor: isOnline ? '#10B981' : '#EF4444'
              }}
              className="pulse-indicator"
            />
            <span>{isOnline ? 'LIVE API' : 'API OFFLINE'}</span>
          </div>

          {/* Registered device types (derived from each device's hardware_type) */}
          <div
            style={{
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              padding: '4px 10px',
              borderRadius: '9999px',
              backgroundColor: '#0A0A0A',
              border: '1px solid #1F1F1F',
              fontSize: '10px',
              fontWeight: 500,
              letterSpacing: '0.04em',
              color: '#888'
            }}
          >
            <Cpu size={11} color="#666" />
            <span>
              {health
                ? `Simulated: ${health.devices_by_hardware_type?.SIMULATED ?? 0} · ZedBoard Prototype: ${health.devices_by_hardware_type?.ZEDBOARD_PROTOTYPE ?? 0}`
                : 'Devices: —'}
            </span>
          </div>

        </div>
      </header>

      {/* ================================================================= */}
      {/* MAIN VIEWPORT CONTENT                                             */}
      {/* ================================================================= */}
      <main style={{ flex: 1, position: 'relative' }}>
        {activeView === 'landing' ? (
          <LandingPage
            onEnterCommandCenter={() => navigateTo('command', undefined, 'auth')}
            onExploreSystem={() => navigateTo('landing', 'problem', 'overview')}
            health={health}
            devices={devices}
            events={events}
          />
        ) : (
          <CommandCenter
            view={activeDockSection === 'security' ? 'security' : 'auth'}
            onBackToHome={() => navigateTo('landing', 'hero', 'home')}
          />
        )}
      </main>

      {/* ================================================================= */}
      {/* FLOATING BOTTOM-CENTER NAVIGATION DOCK                            */}
      {/* Inspired by ALIBI & reference screenshots                         */}
      {/* ================================================================= */}
      <nav
        className="dock-container"
        aria-label="Bottom Navigation Dock"
      >
        {/* 1. Home Icon */}
        <button
          onClick={() => navigateTo('landing', 'hero', 'home')}
          className={`dock-item ${activeDockSection === 'home' && activeView === 'landing' ? 'active' : ''}`}
          title="Home / Hero"
          aria-label="Home"
        >
          <Home size={15} />
          {activeDockSection === 'home' && activeView === 'landing' && <span className="dock-active-dot" />}
        </button>

        {/* 2. Overview / The Process Icon */}
        <button
          onClick={() => navigateTo('landing', 'process', 'overview')}
          className={`dock-item ${activeDockSection === 'overview' && activeView === 'landing' ? 'active' : ''}`}
          title="Overview & The Process"
          aria-label="Overview"
        >
          <Activity size={15} />
          {activeDockSection === 'overview' && activeView === 'landing' && <span className="dock-active-dot" />}
        </button>

        {/* 3. Authentication Console Icon */}
        <button
          onClick={() => navigateTo('command', undefined, 'auth')}
          className={`dock-item ${activeView === 'command' && activeDockSection === 'auth' ? 'active' : ''}`}
          title="Authentication Console"
          aria-label="Authentication"
        >
          <Key size={15} />
          {activeView === 'command' && activeDockSection === 'auth' && <span className="dock-active-dot" />}
        </button>

        {/* 4. Security Events Icon */}
        <button
          onClick={() => navigateTo('command', undefined, 'security')}
          className={`dock-item ${activeView === 'command' && activeDockSection === 'security' ? 'active' : ''}`}
          title="Security Events Telemetry"
          aria-label="Security Events"
        >
          <Shield size={15} />
          {activeView === 'command' && activeDockSection === 'security' && <span className="dock-active-dot" />}
        </button>

        {/* 5. System Architecture Icon */}
        <button
          onClick={() => navigateTo('landing', 'architecture', 'architecture')}
          className={`dock-item ${activeDockSection === 'architecture' && activeView === 'landing' ? 'active' : ''}`}
          title="System Architecture"
          aria-label="Architecture"
        >
          <Layers size={15} />
          {activeDockSection === 'architecture' && activeView === 'landing' && <span className="dock-active-dot" />}
        </button>
      </nav>

    </div>
  );
};

export default App;
