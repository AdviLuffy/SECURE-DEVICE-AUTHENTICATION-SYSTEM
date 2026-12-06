import React, { useState } from 'react';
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
import { useDashboardData } from './useDashboardData';

type DockSection = 'home' | 'overview' | 'auth' | 'security' | 'architecture';

/** Top-bar API pill: green LIVE, calm amber OFFLINE, grey while the first poll runs. */
const ApiPill: React.FC<{ online: boolean | null }> = ({ online }) => {
  const color = online === true ? '#10B981' : online === false ? '#F59E0B' : '#777';
  const rgb = online === true ? '16, 185, 129' : online === false ? '245, 158, 11' : '120, 120, 120';
  return (
    <div
      data-api-state={online === true ? 'live' : online === false ? 'offline' : 'connecting'}
      style={{
        display: 'flex', alignItems: 'center', gap: '6px', padding: '4px 10px', borderRadius: '9999px',
        backgroundColor: `rgba(${rgb}, 0.06)`, border: `1px solid rgba(${rgb}, 0.22)`,
        fontSize: '10px', fontWeight: 600, letterSpacing: '0.08em', textTransform: 'uppercase', color
      }}
    >
      <span style={{ width: '5px', height: '5px', borderRadius: '50%', backgroundColor: color }} className="pulse-indicator" />
      <span>{online === true ? 'LIVE API' : online === false ? 'OFFLINE' : 'CONNECTING'}</span>
    </div>
  );
};

export const App: React.FC = () => {
  const [activeView, setActiveView] = useState<'landing' | 'command'>('landing');
  const [activeDockSection, setActiveDockSection] = useState<DockSection>('home');
  const data = useDashboardData();
  const { health } = data;

  const navigateTo = (view: 'landing' | 'command', sectionId?: string, dockItem?: DockSection) => {
    setActiveView(view);
    if (dockItem) setActiveDockSection(dockItem);
    if (view === 'landing' && sectionId) {
      setTimeout(() => document.getElementById(sectionId)?.scrollIntoView({ behavior: 'smooth' }), 50);
    } else {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  };

  const dockButton = (
    section: DockSection, view: 'landing' | 'command', label: string, title: string,
    icon: React.ReactNode, sectionId?: string
  ) => {
    const active = activeView === view && activeDockSection === section;
    return (
      <button
        onClick={() => navigateTo(view, sectionId, section)}
        className={`dock-item ${active ? 'active' : ''}`}
        title={title}
        aria-label={label}
      >
        {icon}
        {active && <span className="dock-active-dot" />}
      </button>
    );
  };

  return (
    <div style={{ minHeight: '100vh', display: 'flex', flexDirection: 'column', backgroundColor: '#050505', color: '#F5F5F5' }}>

      {/* MINIMAL TOP BAR */}
      <header
        style={{
          position: 'sticky', top: 0, zIndex: 900,
          backgroundColor: 'rgba(5, 5, 5, 0.85)', backdropFilter: 'blur(16px)', WebkitBackdropFilter: 'blur(16px)',
          borderBottom: '1px solid #141414', padding: '16px 28px',
          display: 'flex', justifyContent: 'space-between', alignItems: 'center'
        }}
      >
        <div onClick={() => navigateTo('landing', 'hero', 'home')} style={{ cursor: 'pointer', display: 'flex', alignItems: 'center', gap: '8px' }}>
          <span style={{ fontSize: '13px', fontWeight: 700, letterSpacing: '0.14em', textTransform: 'uppercase', color: '#F5F5F5' }}>
            DEVICE AUTH
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <ApiPill online={data.online} />
          {/* Registered device types (derived from each device's hardware_type) */}
          <div
            style={{
              display: 'flex', alignItems: 'center', gap: '6px', padding: '4px 10px', borderRadius: '9999px',
              backgroundColor: '#0A0A0A', border: '1px solid #1F1F1F',
              fontSize: '10px', fontWeight: 500, letterSpacing: '0.04em', color: '#888'
            }}
          >
            <Cpu size={11} color="#666" />
            <span>
              {health
                ? `ZedBoard Prototype: ${health.devices_by_hardware_type?.ZEDBOARD_PROTOTYPE ?? 0} · Simulated: ${health.devices_by_hardware_type?.SIMULATED ?? 0}`
                : 'Devices: —'}
            </span>
          </div>
        </div>
      </header>

      <main style={{ flex: 1, position: 'relative' }}>
        {activeView === 'landing' ? (
          <LandingPage
            onEnterCommandCenter={() => navigateTo('command', undefined, 'auth')}
            onExploreSystem={() => navigateTo('landing', 'problem', 'overview')}
            health={health}
            devices={data.devices}
            events={data.events}
          />
        ) : (
          <CommandCenter view={activeDockSection === 'security' ? 'security' : 'auth'} data={data} />
        )}
      </main>

      {/* FLOATING BOTTOM-CENTER NAVIGATION DOCK */}
      <nav className="dock-container" aria-label="Bottom Navigation Dock">
        {dockButton('home', 'landing', 'Home', 'Home', <Home size={15} />, 'hero')}
        {dockButton('overview', 'landing', 'Overview', 'Overview & The Process', <Activity size={15} />, 'process')}
        {dockButton('auth', 'command', 'Authentication', 'Command Center', <Key size={15} />)}
        {dockButton('security', 'command', 'Security Events', 'Security Events', <Shield size={15} />)}
        {dockButton('architecture', 'landing', 'Architecture', 'System Architecture', <Layers size={15} />, 'architecture')}
      </nav>
    </div>
  );
};

export default App;
