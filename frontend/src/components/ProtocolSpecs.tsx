import React from 'react';
import { Cpu, FileCheck, Lock, CheckCircle2, Terminal } from 'lucide-react';

export const ProtocolSpecs: React.FC = () => {
  return (
    <div className="animate-fade-in" style={{ maxWidth: '1100px', margin: '0 auto', padding: '40px 20px 120px' }}>
      
      {/* Title */}
      <div style={{ marginBottom: '36px' }}>
        <div style={{ display: 'inline-flex', alignItems: 'center', gap: '8px', padding: '4px 10px', borderRadius: '9999px', backgroundColor: 'rgba(255,255,255,0.05)', border: '1px solid #242424', marginBottom: '14px', fontSize: '11px', textTransform: 'uppercase', letterSpacing: '0.06em', color: '#818CF8' }}>
          Technical Specification & Roadmap
        </div>
        <h1 style={{ fontSize: '32px', marginBottom: '12px' }}>Attestation Protocol & ZedBoard Integration</h1>
        <p style={{ color: '#969696', fontSize: '15px', maxWidth: '750px', lineHeight: 1.6 }}>
          Zero-trust device authentication architecture designed for integration with Caliptra open-source Root of Trust on the Xilinx ZedBoard Zynq-7000 XC7Z020 FPGA platform.
        </p>
      </div>

      {/* Protocol Diagram Card */}
      <div className="card" style={{ marginBottom: '28px' }}>
        <h2 style={{ fontSize: '18px', marginBottom: '16px' }}>5-Step Challenge-Response Workflow</h2>
        
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '14px', position: 'relative' }}>
          
          <div className="card-secondary" style={{ backgroundColor: '#060606', border: '1px solid #242424' }}>
            <div style={{ color: '#818CF8', fontWeight: 600, fontSize: '11px', textTransform: 'uppercase', marginBottom: '6px' }}>Step 1: Nonce</div>
            <h4 style={{ fontSize: '14px', marginBottom: '6px' }}>Challenge Request</h4>
            <p style={{ fontSize: '12px', color: '#969696', lineHeight: 1.4 }}>
              Device requests fresh 256-bit cryptographically random nonce with 60s expiration time.
            </p>
          </div>

          <div className="card-secondary" style={{ backgroundColor: '#060606', border: '1px solid #242424' }}>
            <div style={{ color: '#818CF8', fontWeight: 600, fontSize: '11px', textTransform: 'uppercase', marginBottom: '6px' }}>Step 2: Sign</div>
            <h4 style={{ fontSize: '14px', marginBottom: '6px' }}>Evidence Generation</h4>
            <p style={{ fontSize: '12px', color: '#969696', lineHeight: 1.4 }}>
              Edge device signs canonical JSON payload using its private key (Ed25519) + SHA-256 firmware hash.
            </p>
          </div>

          <div className="card-secondary" style={{ backgroundColor: '#060606', border: '1px solid #242424' }}>
            <div style={{ color: '#818CF8', fontWeight: 600, fontSize: '11px', textTransform: 'uppercase', marginBottom: '6px' }}>Step 3: Verify</div>
            <h4 style={{ fontSize: '14px', marginBottom: '6px' }}>Replay & Signature</h4>
            <p style={{ fontSize: '12px', color: '#969696', lineHeight: 1.4 }}>
              Server atomically consumes nonce (preventing reuse) and verifies digital signature against registry.
            </p>
          </div>

          <div className="card-secondary" style={{ backgroundColor: '#060606', border: '1px solid #242424' }}>
            <div style={{ color: '#818CF8', fontWeight: 600, fontSize: '11px', textTransform: 'uppercase', marginBottom: '6px' }}>Step 4: Policy</div>
            <h4 style={{ fontSize: '14px', marginBottom: '6px' }}>Firmware Check</h4>
            <p style={{ fontSize: '12px', color: '#969696', lineHeight: 1.4 }}>
              Submitted firmware hash is matched against approved baseline to guarantee tamper-free code.
            </p>
          </div>

          <div className="card-secondary" style={{ backgroundColor: '#060606', border: '1px solid #242424' }}>
            <div style={{ color: '#10B981', fontWeight: 600, fontSize: '11px', textTransform: 'uppercase', marginBottom: '6px' }}>Step 5: Gated</div>
            <h4 style={{ fontSize: '14px', marginBottom: '6px' }}>Session Token</h4>
            <p style={{ fontSize: '12px', color: '#969696', lineHeight: 1.4 }}>
              Server issues a 300-second session token. Only subsequent sensor submissions with this token are accepted.
            </p>
          </div>
        </div>
      </div>

      {/* Canonical Evidence & Math Section */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))', gap: '20px', marginBottom: '28px' }}>
        
        <div className="card">
          <h3 style={{ fontSize: '16px', marginBottom: '12px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <FileCheck size={18} color="#F5F5F5" />
            Deterministic Canonical Serialization
          </h3>
          <p style={{ fontSize: '13px', color: '#969696', lineHeight: 1.5, marginBottom: '14px' }}>
            To guarantee zero signature malleability between independent platforms, both edge device and verifier serialize evidence according to strict deterministic JSON rules (alphabetically sorted keys, no whitespace separators):
          </p>
          <div className="code-box" style={{ fontSize: '11px', lineHeight: 1.6 }}>
            {`{
  "device_id": "SIM-DEV-ZED-001",
  "firmware_measurement": "e3b0c44298fc1c149afbf4c8...",
  "nonce": "7a94b8e21c0...",
  "protocol_version": "1.0",
  "timestamp": 1729000000
}`}
          </div>
        </div>

        <div className="card">
          <h3 style={{ fontSize: '16px', marginBottom: '12px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Lock size={18} color="#10B981" />
            Atomic Replay Protection Model
          </h3>
          <p style={{ fontSize: '13px', color: '#969696', lineHeight: 1.5, marginBottom: '14px' }}>
            Replay attacks are mitigated by an atomic check-and-consume transaction in the persistence layer:
          </p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', fontSize: '12px', color: '#A3A3A3' }}>
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: '8px' }}>
              <CheckCircle2 size={16} color="#10B981" style={{ flexShrink: 0, marginTop: '2px' }} />
              <span>Each nonce is 256 bits of CSPRNG entropy issued exclusively per device.</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: '8px' }}>
              <CheckCircle2 size={16} color="#10B981" style={{ flexShrink: 0, marginTop: '2px' }} />
              <span>TTL expiration defaults to 60 seconds; expired challenges are rejected.</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'flex-start', gap: '8px' }}>
              <CheckCircle2 size={16} color="#10B981" style={{ flexShrink: 0, marginTop: '2px' }} />
              <span>Once inspected (pass or fail), the record is flagged as consumed, blocking race replays.</span>
            </div>
          </div>
        </div>

      </div>

      {/* Target Hardware Architecture: ZedBoard + Caliptra */}
      <div className="card" style={{ background: 'linear-gradient(180deg, #0C0C0C 0%, #060606 100%)' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '16px' }}>
          <Cpu size={22} color="#818CF8" />
          <h2 style={{ fontSize: '20px' }}>ZedBoard Zynq-7000 XC7Z020 Hardware Integration Plan</h2>
        </div>

        <p style={{ fontSize: '14px', color: '#969696', lineHeight: 1.6, marginBottom: '20px' }}>
          The hardware Root of Trust phase transitions this software prototype into silicon-backed attestation on the Xilinx ZedBoard:
        </p>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '18px' }}>
          
          <div className="card-secondary" style={{ backgroundColor: '#080808' }}>
            <div style={{ fontSize: '13px', fontWeight: 600, color: '#F5F5F5', marginBottom: '6px' }}>
              1. Caliptra Silicon RoT IP Core
            </div>
            <p style={{ fontSize: '12px', color: '#888', lineHeight: 1.5 }}>
              Instantiated in the ZedBoard Zynq PL (Programmable Logic) fabric or linked via AXI-Lite/SPI bus. Provides hardwired cryptographic engines (ECC P-384 / Ed25519, SHA-384 / SHA-256) and secure key isolation.
            </p>
          </div>

          <div className="card-secondary" style={{ backgroundColor: '#080808' }}>
            <div style={{ fontSize: '13px', fontWeight: 600, color: '#F5F5F5', marginBottom: '6px' }}>
              2. Measured Boot Chain (DICE / RIV)
            </div>
            <p style={{ fontSize: '12px', color: '#888', lineHeight: 1.5 }}>
              On-chip ROM computes measurement of first-stage bootloader (FSBL) and Zynq ARM Cortex-A9 software before releasing processor reset, writing measurements into hardware PCR registers.
            </p>
          </div>

          <div className="card-secondary" style={{ backgroundColor: '#080808' }}>
            <div style={{ fontSize: '13px', fontWeight: 600, color: '#F5F5F5', marginBottom: '6px' }}>
              3. Caliptra Attestation Certificates
            </div>
            <p style={{ fontSize: '12px', color: '#888', lineHeight: 1.5 }}>
              Replaces self-calculated software hashes with Caliptra signed DICE Evidence (DPE) certificates backed by physical silicon Unique Device Secret (UDS).
            </p>
          </div>

        </div>

        <div style={{ marginTop: '24px', paddingTop: '16px', borderTop: '1px solid #1a1a1a', display: 'flex', alignItems: 'center', gap: '12px', fontSize: '12px', color: '#686868' }}>
          <Terminal size={16} />
          <span>Standalone Python simulator can be executed directly via <code>python simulator/device_simulator.py --honest</code>.</span>
        </div>
      </div>

    </div>
  );
};
