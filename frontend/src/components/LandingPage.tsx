import React from 'react';
import {
  ArrowRight,
  Cpu,
  CheckCircle
} from 'lucide-react';
import type { Device, HealthStatus, SecurityEvent } from '../types';

interface LandingPageProps {
  onEnterCommandCenter: () => void;
  onExploreSystem: () => void;
  health: HealthStatus | null;
  devices: Device[];
  events: SecurityEvent[];
}

export const LandingPage: React.FC<LandingPageProps> = ({
  onEnterCommandCenter,
  onExploreSystem,
  health,
  devices,
  events
}) => {
  const currentDev = devices[0];

  return (
    <div style={{ position: 'relative', overflowX: 'hidden' }}>
      
      {/* Background radial depth glow */}
      <div className="cinematic-glow" />

      {/* ================================================================= */}
      {/* HERO SECTION                                                      */}
      {/* ================================================================= */}
      <section
        id="hero"
        style={{
          minHeight: 'calc(100vh - 70px)',
          display: 'flex',
          flexDirection: 'column',
          justifyContent: 'center',
          alignItems: 'center',
          textAlign: 'center',
          padding: '80px 24px 100px',
          position: 'relative',
          zIndex: 1
        }}
      >
        {/* Eyebrow Label */}
        <div className="animate-hero-title" style={{ marginBottom: '28px' }}>
          <span className="eyebrow-label">
            DEVICE IDENTITY / TRUST VERIFICATION
          </span>
          <div className="accent-line-center" />
        </div>

        {/* Massive Bold Heading */}
        <h1
          className="animate-hero-title"
          style={{
            fontSize: 'clamp(44px, 7.5vw, 96px)',
            fontWeight: 800,
            letterSpacing: '-0.04em',
            lineHeight: 0.94,
            color: '#F5F5F5',
            margin: '0 0 28px',
            maxWidth: '1100px',
            textTransform: 'uppercase'
          }}
        >
          SECURE DEVICE<br />
          AUTHENTICATION
        </h1>

        {/* Supporting Headline */}
        <div
          className="animate-hero-sub"
          style={{
            fontSize: 'clamp(19px, 2.2vw, 25px)',
            color: '#D4D4D4',
            fontWeight: 400,
            letterSpacing: '-0.01em',
            marginBottom: '16px'
          }}
        >
          Trust the device. Verify the data.
        </div>

        {/* Supporting Description */}
        <p
          className="animate-hero-sub"
          style={{
            fontSize: '14px',
            lineHeight: 1.6,
            color: '#7E7E7E',
            maxWidth: '620px',
            margin: '0 auto 40px'
          }}
        >
          A hardware-rooted security system designed to verify device identity and firmware integrity before accepting sensor data.
        </p>

        {/* Hero Actions */}
        <div
          className="animate-hero-actions"
          style={{
            display: 'flex',
            gap: '14px',
            justifyContent: 'center',
            alignItems: 'center',
            flexWrap: 'wrap',
            marginBottom: '64px'
          }}
        >
          <button
            onClick={onEnterCommandCenter}
            className="btn-pill-primary"
          >
            <span>Enter Command Center</span>
            <ArrowRight size={15} />
          </button>

          <button
            onClick={onExploreSystem}
            className="btn-pill-secondary"
          >
            <span>Explore the System</span>
          </button>
        </div>

        {/* Prototype Transparency Notice */}
        <div style={{ maxWidth: '680px', width: '100%', margin: '0 auto' }}>
          <div className="disclaimer-box" style={{ textAlign: 'left', backgroundColor: 'rgba(10, 10, 10, 0.7)' }}>
            <Cpu size={16} style={{ color: '#737373', flexShrink: 0, marginTop: '2px' }} />
            <div>
              <span style={{ color: '#E5E5E5', fontWeight: 500 }}>Software Prototype Status:</span>{' '}
              The current implementation is a software device simulator modeling the cryptographic challenge-response protocol planned for a <strong>Xilinx ZedBoard Zynq-7000 XC7Z020</strong> with a <strong>Caliptra hardware Root of Trust</strong>. Physical hardware integration is pending.
            </div>
          </div>
        </div>

        {/* Scroll indicator */}
        <div
          style={{
            position: 'absolute',
            bottom: '24px',
            display: 'flex',
            flexDirection: 'column',
            alignItems: 'center',
            gap: '8px'
          }}
        >
          <span style={{ fontSize: '9px', letterSpacing: '0.24em', textTransform: 'uppercase', color: '#444' }}>
            SCROLL
          </span>
          <div className="scroll-indicator-arrow" style={{ width: '1px', height: '24px', background: 'linear-gradient(180deg, #444, transparent)' }} />
        </div>
      </section>

      <hr className="hairline-divider" />

      {/* ================================================================= */}
      {/* SECTION A — THE PROBLEM                                           */}
      {/* ================================================================= */}
      <section
        id="problem"
        style={{
          maxWidth: '1120px',
          margin: '0 auto',
          padding: '110px 24px',
          position: 'relative'
        }}
      >
        <div style={{ marginBottom: '18px' }}>
          <span className="section-num">01 / THE PROBLEM</span>
          <div className="accent-line-left" />
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '48px', alignItems: 'flex-start' }}>
          <div>
            <h2
              style={{
                fontSize: 'clamp(32px, 4.5vw, 54px)',
                fontWeight: 700,
                letterSpacing: '-0.03em',
                lineHeight: 1.05,
                color: '#F5F5F5'
              }}
            >
              Identity should be verified before data is trusted.
            </h2>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '20px', fontSize: '15px', color: '#8E8E8E', lineHeight: 1.6 }}>
            <p>
              In conventional IoT deployments, edge sensors submit telemetry directly to server endpoints using static API keys or claimed device identifiers. A compromised gateway or attacker in the middle can fabricate readings with impunity.
            </p>
            <p>
              A server should never accept sensor readings solely because a client claims to be a known device. Trust must be earned dynamically: the server challenges the device, validates its cryptographic private key, inspects its boot firmware measurement, and confirms fresh single-use execution before admitting any reading.
            </p>
            <div style={{ borderLeft: '1px solid #282828', paddingLeft: '16px', color: '#555', fontSize: '13px' }}>
              Zero trust means zero implicit acceptance: unauthenticated payloads are dropped at the ingress layer.
            </div>
          </div>
        </div>
      </section>

      <hr className="hairline-divider" />

      {/* ================================================================= */}
      {/* SECTION B — THE PROCESS                                           */}
      {/* ================================================================= */}
      <section
        id="process"
        style={{
          maxWidth: '1120px',
          margin: '0 auto',
          padding: '110px 24px'
        }}
      >
        <div style={{ marginBottom: '18px' }}>
          <span className="section-num">02 / THE PROCESS</span>
          <div className="accent-line-left" />
        </div>

        <h2
          style={{
            fontSize: 'clamp(32px, 4.2vw, 48px)',
            fontWeight: 700,
            letterSpacing: '-0.03em',
            lineHeight: 1.1,
            color: '#F5F5F5',
            marginBottom: '64px',
            maxWidth: '780px'
          }}
        >
          Prove identity. Verify integrity. Control access.
        </h2>

        {/* 4 Sequential Stages */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: '24px' }}>
          
          {/* Stage 1 */}
          <div style={{ padding: '24px 0', borderTop: '1px solid #1C1C1C' }}>
            <div style={{ fontSize: '11px', letterSpacing: '0.14em', color: '#686868', marginBottom: '12px' }}>
              STAGE 01
            </div>
            <h3 style={{ fontSize: '17px', color: '#F5F5F5', marginBottom: '10px', fontWeight: 600 }}>
              01 — Challenge
            </h3>
            <p style={{ fontSize: '13px', color: '#888', lineHeight: 1.55 }}>
              The server generates a fresh, unpredictable 256-bit single-use challenge nonce with an active 60-second expiration window.
            </p>
          </div>

          {/* Stage 2 */}
          <div style={{ padding: '24px 0', borderTop: '1px solid #1C1C1C' }}>
            <div style={{ fontSize: '11px', letterSpacing: '0.14em', color: '#686868', marginBottom: '12px' }}>
              STAGE 02
            </div>
            <h3 style={{ fontSize: '17px', color: '#F5F5F5', marginBottom: '10px', fontWeight: 600 }}>
              02 — Verify
            </h3>
            <p style={{ fontSize: '13px', color: '#888', lineHeight: 1.55 }}>
              The server verifies the device's cryptographic Ed25519 digital signature against its registered public key over canonical evidence bytes.
            </p>
          </div>

          {/* Stage 3 */}
          <div style={{ padding: '24px 0', borderTop: '1px solid #1C1C1C' }}>
            <div style={{ fontSize: '11px', letterSpacing: '0.14em', color: '#686868', marginBottom: '12px' }}>
              STAGE 03
            </div>
            <h3 style={{ fontSize: '17px', color: '#F5F5F5', marginBottom: '10px', fontWeight: 600 }}>
              03 — Validate
            </h3>
            <p style={{ fontSize: '13px', color: '#888', lineHeight: 1.55 }}>
              The server checks challenge freshness, single-use nonce consumption, and the approved SHA-256 firmware measurement policy.
            </p>
          </div>

          {/* Stage 4 */}
          <div style={{ padding: '24px 0', borderTop: '1px solid #1C1C1C' }}>
            <div style={{ fontSize: '11px', letterSpacing: '0.14em', color: '#10B981', marginBottom: '12px' }}>
              STAGE 04
            </div>
            <h3 style={{ fontSize: '17px', color: '#F5F5F5', marginBottom: '10px', fontWeight: 600 }}>
              04 — Authorize
            </h3>
            <p style={{ fontSize: '13px', color: '#888', lineHeight: 1.55 }}>
              The server permits sensor-data submission only when all required authentication checks succeed, issuing a short-lived session token.
            </p>
          </div>

        </div>
      </section>

      <hr className="hairline-divider" />

      {/* ================================================================= */}
      {/* SECTION C — SYSTEM ARCHITECTURE                                   */}
      {/* ================================================================= */}
      <section
        id="architecture"
        style={{
          maxWidth: '1120px',
          margin: '0 auto',
          padding: '110px 24px'
        }}
      >
        <div style={{ marginBottom: '18px' }}>
          <span className="section-num">03 / SYSTEM ARCHITECTURE</span>
          <div className="accent-line-left" />
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: '48px', alignItems: 'flex-start', marginBottom: '48px' }}>
          <div>
            <h2
              style={{
                fontSize: 'clamp(32px, 4.2vw, 48px)',
                fontWeight: 700,
                letterSpacing: '-0.03em',
                lineHeight: 1.1,
                color: '#F5F5F5'
              }}
            >
              A software verifier.<br />A hardware-rooted future.
            </h2>
          </div>

          <p style={{ fontSize: '15px', color: '#8E8E8E', lineHeight: 1.6 }}>
            The current system provides full cryptographic protocol verification in software. Every component maps directly to the target hardware architecture: the software simulator models the Xilinx ZedBoard, the local private key simulates DICE eFuses, and the SHA-256 measurement models Caliptra PCR registers.
          </p>
        </div>

        {/* Architecture Flow Diagram */}
        <div
          style={{
            backgroundColor: '#070707',
            border: '1px solid #1C1C1C',
            borderRadius: '8px',
            padding: '36px',
            marginBottom: '32px'
          }}
        >
          <div style={{ fontSize: '11px', letterSpacing: '0.14em', textTransform: 'uppercase', color: '#686868', marginBottom: '24px' }}>
            Zero-Trust Attestation Flow
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '20px' }}>
            
            <div style={{ borderLeft: '1px solid #282828', paddingLeft: '14px' }}>
              <div style={{ fontSize: '11px', color: '#686868', marginBottom: '4px' }}>EDGE DEVICE (SIMULATED)</div>
              <div style={{ fontSize: '14px', color: '#F5F5F5', fontWeight: 600, marginBottom: '6px' }}>Private Key & Measurement</div>
              <div style={{ fontSize: '12px', color: '#888' }}>
                Ed25519 signing key kept solely on device. Computes boot image SHA-256 hash.
              </div>
            </div>

            <div style={{ borderLeft: '1px solid #282828', paddingLeft: '14px' }}>
              <div style={{ fontSize: '11px', color: '#686868', marginBottom: '4px' }}>REPLAY SHIELD</div>
              <div style={{ fontSize: '14px', color: '#F5F5F5', fontWeight: 600, marginBottom: '6px' }}>Atomic Nonce Consumer</div>
              <div style={{ fontSize: '12px', color: '#888' }}>
                256-bit CSPRNG challenge consumed atomically upon verification to block re-injection.
              </div>
            </div>

            <div style={{ borderLeft: '1px solid #282828', paddingLeft: '14px' }}>
              <div style={{ fontSize: '11px', color: '#686868', marginBottom: '4px' }}>POLICY ENGINE</div>
              <div style={{ fontSize: '14px', color: '#F5F5F5', fontWeight: 600, marginBottom: '6px' }}>Public Key & Hash Match</div>
              <div style={{ fontSize: '12px', color: '#888' }}>
                Verifies signature with registered public key; matches firmware measurement against policy.
              </div>
            </div>

            <div style={{ borderLeft: '1px solid #282828', paddingLeft: '14px' }}>
              <div style={{ fontSize: '11px', color: '#10B981', marginBottom: '4px' }}>INGESTION GATEWAY</div>
              <div style={{ fontSize: '14px', color: '#F5F5F5', fontWeight: 600, marginBottom: '6px' }}>Ephemeral Session Token</div>
              <div style={{ fontSize: '12px', color: '#888' }}>
                Grants short-lived session token. Temperature telemetry rejected without valid session.
              </div>
            </div>

          </div>
        </div>

        {/* ZedBoard Hardware Details */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '20px' }}>
          <div className="minimal-card">
            <h4 style={{ fontSize: '14px', color: '#F5F5F5', marginBottom: '8px' }}>Caliptra Silicon RoT</h4>
            <p style={{ fontSize: '12px', color: '#888', lineHeight: 1.5 }}>
              Open-source silicon Root of Trust IP core instantiated in the ZedBoard Zynq-7000 PL fabric, providing physical cryptographic boundary and immutable DICE key derivation.
            </p>
          </div>

          <div className="minimal-card">
            <h4 style={{ fontSize: '14px', color: '#F5F5F5', marginBottom: '8px' }}>Measured Boot Chain</h4>
            <p style={{ fontSize: '12px', color: '#888', lineHeight: 1.5 }}>
              On-chip ROM measures the initial bootloader and Cortex-A9 software before execution, storing cryptographically signed measurements in hardware PCR registers.
            </p>
          </div>

          <div className="minimal-card">
            <h4 style={{ fontSize: '14px', color: '#F5F5F5', marginBottom: '8px' }}>Hardware Transparency</h4>
            <p style={{ fontSize: '12px', color: '#888', lineHeight: 1.5 }}>
              The software simulator explicitly surfaces all limitations: software-calculated hashes are not claimed to be hardware-backed until physical silicon is attached.
            </p>
          </div>
        </div>
      </section>

      <hr className="hairline-divider" />

      {/* ================================================================= */}
      {/* SECTION D — COMMAND CENTER PREVIEW                                */}
      {/* ================================================================= */}
      <section
        id="preview"
        style={{
          maxWidth: '1120px',
          margin: '0 auto',
          padding: '110px 24px'
        }}
      >
        <div style={{ marginBottom: '18px' }}>
          <span className="section-num">04 / COMMAND CENTER</span>
          <div className="accent-line-left" />
        </div>

        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', flexWrap: 'wrap', gap: '24px', marginBottom: '40px' }}>
          <div>
            <h2
              style={{
                fontSize: 'clamp(32px, 4.2vw, 48px)',
                fontWeight: 700,
                letterSpacing: '-0.03em',
                lineHeight: 1.1,
                color: '#F5F5F5'
              }}
            >
              Every verification has an outcome.
            </h2>
          </div>

          <button
            onClick={onEnterCommandCenter}
            className="btn-pill-primary"
          >
            <span>Open Command Center</span>
            <ArrowRight size={15} />
          </button>
        </div>

        {/* Live System Preview Console Card */}
        <div
          style={{
            backgroundColor: '#090909',
            border: '1px solid #1E1E1E',
            borderRadius: '8px',
            padding: '28px'
          }}
        >
          {/* Header row */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px', paddingBottom: '16px', borderBottom: '1px solid #161616' }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
              <span style={{ width: '7px', height: '7px', borderRadius: '50%', backgroundColor: health ? '#10B981' : '#EF4444' }} className="pulse-indicator" />
              <span className="font-mono" style={{ fontSize: '12px', color: '#F5F5F5' }}>
                GATEWAY: {health ? health.app_name : 'OFFLINE'}
              </span>
            </div>
            <span className="badge badge-simulated">
              {currentDev ? currentDev.hardware_type : 'SIMULATED'}
            </span>
          </div>

          {/* Quick telemetry metrics */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '20px', marginBottom: '24px' }}>
            <div>
              <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.12em', color: '#555', marginBottom: '4px' }}>
                DEVICE ID
              </div>
              <div className="font-mono" style={{ fontSize: '14px', color: '#F5F5F5' }}>
                {currentDev ? currentDev.device_id : 'SIM-DEV-ZED-001'}
              </div>
            </div>

            <div>
              <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.12em', color: '#555', marginBottom: '4px' }}>
                AUTHENTICATION STATUS
              </div>
              <div style={{ fontSize: '14px', color: '#10B981', display: 'flex', alignItems: 'center', gap: '6px' }}>
                <CheckCircle size={14} />
                <span>{currentDev?.last_authenticated_at ? 'Verified' : 'Ready'}</span>
              </div>
            </div>

            <div>
              <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.12em', color: '#555', marginBottom: '4px' }}>
                ACTIVE SESSIONS
              </div>
              <div className="font-mono" style={{ fontSize: '14px', color: '#F5F5F5' }}>
                {health?.active_sessions_count || 0} Connected
              </div>
            </div>

            <div>
              <div style={{ fontSize: '10px', textTransform: 'uppercase', letterSpacing: '0.12em', color: '#555', marginBottom: '4px' }}>
                SECURITY EVENTS
              </div>
              <div className="font-mono" style={{ fontSize: '14px', color: '#F5F5F5' }}>
                {events.length} Telemetry Logs
              </div>
            </div>
          </div>

          {/* Recent Security Telemetry snippet */}
          <div style={{ borderTop: '1px solid #161616', paddingTop: '16px' }}>
            <div style={{ fontSize: '11px', color: '#555', textTransform: 'uppercase', letterSpacing: '0.1em', marginBottom: '10px' }}>
              Latest Security Telemetry
            </div>
            {events.length > 0 ? (
              <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                {events.slice(0, 3).map(e => (
                  <div key={e.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', fontSize: '12px', padding: '6px 0', borderBottom: '1px solid #111' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <span className={`badge ${e.severity === 'CRITICAL' ? 'badge-rejected' : e.severity === 'WARNING' ? 'badge-warning' : 'badge-verified'}`} style={{ fontSize: '9px', padding: '1px 6px' }}>
                        {e.severity}
                      </span>
                      <span className="font-mono" style={{ color: '#DDD' }}>{e.event_type}</span>
                    </div>
                    <span style={{ fontSize: '11px', color: '#555' }}>
                      {new Date(e.timestamp * 1000).toLocaleTimeString()}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <div style={{ fontSize: '12px', color: '#555' }}>No security events recorded yet.</div>
            )}
          </div>
        </div>
      </section>

      <hr className="hairline-divider" />

      {/* ================================================================= */}
      {/* SECTION E — SECURITY PRINCIPLES                                   */}
      {/* ================================================================= */}
      <section
        id="security"
        style={{
          maxWidth: '1120px',
          margin: '0 auto',
          padding: '110px 24px'
        }}
      >
        <div style={{ marginBottom: '18px' }}>
          <span className="section-num">05 / SECURITY</span>
          <div className="accent-line-left" />
        </div>

        <h2
          style={{
            fontSize: 'clamp(32px, 4.2vw, 48px)',
            fontWeight: 700,
            letterSpacing: '-0.03em',
            lineHeight: 1.1,
            color: '#F5F5F5',
            marginBottom: '64px',
            maxWidth: '780px'
          }}
        >
          Trust is earned through verification.
        </h2>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '32px' }}>
          
          <div style={{ borderLeft: '1px solid #202020', paddingLeft: '20px' }}>
            <h3 style={{ fontSize: '16px', color: '#F5F5F5', marginBottom: '10px' }}>
              1. Cryptographic Identity
            </h3>
            <p style={{ fontSize: '13px', color: '#888', lineHeight: 1.6 }}>
              Device authenticity is proven using Ed25519 digital signatures. The private key never leaves the edge device memory or physical silicon, preventing identity cloning or spoofing.
            </p>
          </div>

          <div style={{ borderLeft: '1px solid #202020', paddingLeft: '20px' }}>
            <h3 style={{ fontSize: '16px', color: '#F5F5F5', marginBottom: '10px' }}>
              2. Firmware Integrity
            </h3>
            <p style={{ fontSize: '13px', color: '#888', lineHeight: 1.6 }}>
              The device attests its firmware measurement before communication is accepted. A tampered binary or rootkit produces a hash mismatch and is immediately rejected by policy.
            </p>
          </div>

          <div style={{ borderLeft: '1px solid #202020', paddingLeft: '20px' }}>
            <h3 style={{ fontSize: '16px', color: '#F5F5F5', marginBottom: '10px' }}>
              3. Telemetry Access Control
            </h3>
            <p style={{ fontSize: '13px', color: '#888', lineHeight: 1.6 }}>
              Sensor readings cannot be submitted without an active authenticated session token. Any failed verification completely blocks access to protected sensor-data operations.
            </p>
          </div>

        </div>
      </section>

      <hr className="hairline-divider" />

      {/* ================================================================= */}
      {/* CLOSING SECTION                                                   */}
      {/* ================================================================= */}
      <section
        style={{
          maxWidth: '900px',
          margin: '0 auto',
          padding: '120px 24px 100px',
          textAlign: 'center'
        }}
      >
        <h2
          style={{
            fontSize: 'clamp(36px, 5.5vw, 68px)',
            fontWeight: 800,
            letterSpacing: '-0.04em',
            color: '#F5F5F5',
            marginBottom: '28px',
            textTransform: 'uppercase'
          }}
        >
          Verify first.<br />
          <span style={{ color: '#888' }}>Trust the data.</span>
        </h2>

        <div style={{ display: 'flex', justifyContent: 'center', marginBottom: '64px' }}>
          <button
            onClick={onEnterCommandCenter}
            className="btn-pill-primary"
            style={{ padding: '14px 32px', fontSize: '14px' }}
          >
            <span>Enter Command Center</span>
            <ArrowRight size={16} />
          </button>
        </div>

        {/* Minimal Footer */}
        <div style={{ borderTop: '1px solid #1A1A1A', paddingTop: '32px', fontSize: '12px', color: '#555', lineHeight: 1.6 }}>
          <div style={{ fontWeight: 600, color: '#888', textTransform: 'uppercase', letterSpacing: '0.08em', marginBottom: '6px' }}>
            SECURE DEVICE AUTHENTICATION SYSTEM
          </div>
          <div>
            Software Prototype Modeling Zero-Trust Challenge-Response Attestation • Caliptra Hardware RoT on Xilinx ZedBoard XC7Z020 Roadmap
          </div>
        </div>
      </section>

    </div>
  );
};
