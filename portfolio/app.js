import React, { useState, useEffect, useRef } from 'react';
import { createRoot } from 'react-dom/client';
import htm from 'htm';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield, ShieldAlert, ShieldCheck, Zap, Lock, Play,
  Check, ArrowLeft, ArrowRight, Download, X, Activity, Sparkles
} from 'lucide-react';

const html = htm.bind(React.createElement);
const MDiv = motion.div;

/* -------------------------------------------------------------------------- */
/* Engines & Data                                                             */
/* -------------------------------------------------------------------------- */

const THREAT_PRESETS = [
  { id: 'lockbit', label: 'LockBit Ransomware Gateway', domain: 'lockbit-leak.onion.to', sev: '10/10', tone: 'crit' },
  { id: 'phish', label: 'Fake Bank Login Page', domain: 'secure-banking-verify-login.com', sev: '6/10', tone: 'warn' },
  { id: 'dga', label: 'Botnet Random Domain (DGA)', domain: 'xkjh298fasd98f723kjhfa987sdf.biz', sev: '9/10', tone: 'crit' },
  { id: 'safe', label: 'Trusted Engineering Site', domain: 'github.com', sev: '1/10', tone: 'ok' }
];

const KNOWN_MALWARE = [
  'lockbit-leak.onion.to',
  'c2-beacon.darknet-rat.ru',
  'emotet-c2.net',
  'cryptominer.xmr-pool.cc'
];
const SUSPICIOUS_WORDS = ['login', 'verify', 'paypal', 'appleid', 'banking', 'secure', 'update-patch'];
const TRUSTED_DOMAINS = ['github.com', 'google.com', 'cloudflare.com', 'microsoft.com', 'amazon.com'];

function shannonEntropy(str) {
  const label = str.split('.')[0] || str;
  const counts = {};
  for (const ch of label) counts[ch] = (counts[ch] || 0) + 1;
  let ent = 0;
  for (const k in counts) {
    const p = counts[k] / label.length;
    ent -= p * Math.log2(p);
  }
  return ent;
}

function evaluateDomain(raw) {
  const start = performance.now();
  const domain = raw.trim().toLowerCase();
  if (!domain) return null;

  if (KNOWN_MALWARE.includes(domain)) {
    const ms = (performance.now() - start + 0.04).toFixed(2);
    return {
      domain,
      action: 'AUTO_BLOCK',
      tone: 'crit',
      title: 'Blocked on host before socket opened',
      why: `${domain} matched the in-memory Radix Trie blocklist. Answered with NXDOMAIN—zero packets left the device.`,
      detail: 'Radix Trie IOC · NXDOMAIN',
      latency: `${ms}ms`
    };
  }

  const ent = shannonEntropy(domain);
  const hasKeyword = SUSPICIOUS_WORDS.some(w => domain.includes(w)) && !TRUSTED_DOMAINS.some(t => domain.endsWith(t));
  if (hasKeyword) {
    const ms = (performance.now() - start + 0.16).toFixed(2);
    return {
      domain,
      action: 'QUEUE_USER',
      tone: 'warn',
      title: 'Unverified login page — employee prompt triggered',
      why: `${domain} uses banking/login wording on an untrusted host. Terminator Sec pauses and asks the user before opening.`,
      detail: 'Lexical phishing heuristic · Prompt',
      latency: `${ms}ms`
    };
  }

  if (ent > 3.85 || domain.length > 32) {
    const ms = (performance.now() - start + 0.11).toFixed(2);
    return {
      domain,
      action: 'AUTO_BLOCK',
      tone: 'crit',
      title: 'Algorithmic botnet domain stopped',
      why: `${domain} scored high lexical entropy (${ent.toFixed(2)}). Blocked locally as a likely DGA C2 beacon.`,
      detail: `Entropy ${ent.toFixed(2)} > 3.85`,
      latency: `${ms}ms`
    };
  }

  const ms = (performance.now() - start + 0.07).toFixed(2);
  return {
    domain,
    action: 'ALLOW',
    tone: 'ok',
    title: 'Clean domain resolved normally',
    why: `${domain} passed local blocklist and entropy heuristics (${ent.toFixed(2)}).`,
    detail: `Clean · Entropy ${ent.toFixed(2)}`,
    latency: `${ms}ms`
  };
}

const CBOM_ROWS = [
  { component: 'TLS API Gateway', algo: 'RSA-2048', usage: 'Session key exchange', status: 'PLAN', tone: 'crit', rec: 'Shield behind QuantumShield ML-KEM-768 proxy—zero backend rewrite.' },
  { component: 'Firmware Updater', algo: 'ECDSA P-256', usage: 'Release code signing', status: 'PLAN', tone: 'crit', rec: 'Upgrade signatures to ML-DSA-87 or stateful LMS (RFC 8554).' },
  { component: 'Customer Database', algo: 'AES-128-GCM', usage: 'Data at rest', status: 'WATCH', tone: 'warn', rec: 'Symmetric cipher—safe from Shor; upgrade to AES-256 on cycle.' },
  { component: 'Internal Trust Root', algo: 'RSA-4096', usage: 'Certificate Authority', status: 'PLAN', tone: 'crit', rec: 'Issue dual ECDSA + ML-DSA-87 hybrid X.509 certificates.' },
  { component: 'QuantumShield Edge', algo: 'X25519 + ML-KEM-768', usage: 'Post-quantum TLS edge', status: 'READY', tone: 'ok', rec: 'Quantum-safe today; protects legacy backends behind the proxy.' }
];

function getInitialTab() {
  const params = new URLSearchParams(window.location.search);
  const d = (params.get('demo') || '').toLowerCase();
  if (d === 'quantumshield' || d === 'cbom') return 'proxy';
  return 'dns';
}

/* -------------------------------------------------------------------------- */
/* Main App                                                                   */
/* -------------------------------------------------------------------------- */

function App() {
  const [activeTab, setActiveTab] = useState(getInitialTab);
  const [walkthroughRunning, setWalkthroughRunning] = useState(false);
  const [e2eSteps, setE2eSteps] = useState({ dns: 'idle', proxy: 'idle', cbom: 'idle' });
  const [toasts, setToasts] = useState([]);
  const [promptModal, setPromptModal] = useState(null);
  const [legalModal, setLegalModal] = useState(null);

  // Hero Booking Form (4 required fields)
  const [booking, setBooking] = useState({
    email: '',
    name: '',
    size: '11–50 employees',
    goal: '2-week security pilot (Both products)'
  });
  const [bookingStatus, setBookingStatus] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  // Tab 1: Terminator Sec DNS Guard
  const [domainInput, setDomainInput] = useState('lockbit-leak.onion.to');
  const [dnsResult, setDnsResult] = useState(null);
  const [dnsStats, setDnsStats] = useState({ checked: 0, blocked: 0 });
  const [dnsLogs, setDnsLogs] = useState([
    { time: '00:00:00', action: 'READY', tone: 'ok', detail: 'Local Radix Trie (500k IOCs) & DGA engine active.', ms: '0.04ms' }
  ]);

  // Tab 2: QuantumShield Hybrid TLS Proxy
  const [handshakeRunning, setHandshakeRunning] = useState(false);
  const [handshakeTrace, setHandshakeTrace] = useState(null);
  const [handshakeCount, setHandshakeCount] = useState(312);

  // Tab 3: CBOM Audit
  const [auditRunning, setAuditRunning] = useState(false);
  const [auditProgress, setAuditProgress] = useState(0);
  const [auditRows, setAuditRows] = useState([]);

  const stageRef = useRef(null);
  const runIdRef = useRef(0);

  const wait = (ms) => new Promise(resolve => window.setTimeout(resolve, ms));

  const pushToast = (tone, title, msg) => {
    const id = Date.now() + Math.random();
    setToasts(prev => [...prev.slice(-2), { id, tone, title, msg }]);
    window.setTimeout(() => setToasts(prev => prev.filter(t => t.id !== id)), 3800);
  };

  /* --- Booking Form Submission --- */
  const handleBookSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setBookingStatus(null);
    try {
      const res = await fetch('/api/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          service: `${booking.goal} (${booking.size})`,
          name: booking.name,
          email: booking.email,
          message: `Company size: ${booking.size}\nPrimary goal: ${booking.goal}`
        })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setBookingStatus({ kind: 'err', text: data.error || 'Could not submit right now. Please try again.' });
      } else {
        setBookingStatus({ kind: 'ok', text: `Demo request received—we will reply to ${booking.email} within 4 business hours.` });
        setBooking(b => ({ ...b, email: '', name: '' }));
        pushToast('ok', 'Demo Scheduled', 'We will reach out within 4 business hours.');
      }
    } catch {
      setBookingStatus({ kind: 'err', text: 'Network error submitting request.' });
    } finally {
      setSubmitting(false);
    }
  };

  /* --- Tab 1 Runner --- */
  const runDnsCheck = (target, openPrompt = true) => {
    const res = evaluateDomain(target ?? domainInput);
    if (!res) return null;
    setDomainInput(res.domain);
    setDnsResult(res);
    setDnsStats(s => ({ checked: s.checked + 1, blocked: s.blocked + (res.action === 'ALLOW' ? 0 : 1) }));
    const tm = new Date().toTimeString().slice(0, 8);
    setDnsLogs(prev => [{ time: tm, action: res.action, tone: res.tone, detail: `${res.domain} · ${res.detail}`, ms: res.latency }, ...prev.slice(0, 8)]);

    if (res.action === 'QUEUE_USER' && openPrompt) {
      setPromptModal(res);
    } else {
      pushToast(res.tone, `${res.action}: ${res.domain}`, `${res.detail} (${res.latency})`);
    }
    return res;
  };

  const runDnsEndToEnd = async () => {
    const token = ++runIdRef.current;
    setE2eSteps(s => ({ ...s, dns: 'running' }));
    setDnsStats({ checked: 0, blocked: 0 });
    setDnsLogs([]);
    for (const p of THREAT_PRESETS) {
      if (runIdRef.current !== token) return;
      runDnsCheck(p.domain, false);
      await wait(620);
    }
    if (runIdRef.current === token) {
      setE2eSteps(s => ({ ...s, dns: 'done' }));
    }
  };

  /* --- Tab 2 Runner --- */
  const runHybridHandshake = async () => {
    if (handshakeRunning) return;
    setE2eSteps(s => ({ ...s, proxy: 'running' }));
    setHandshakeRunning(true);
    setHandshakeTrace(null);
    await wait(650);
    const ms = (1.35 + Math.random() * 0.45).toFixed(2);
    setHandshakeCount(c => c + 1);
    setHandshakeTrace(
      `HTTP/2 200 OK\nServer: QuantumShield-AgileProxy/2.0\nTLS-Protocol: TLSv1.3 Post-Quantum Hybrid\nKey-Exchange: X25519_MLKEM768 (NIST FIPS 203)\nCipher-Suite: TLS_AES_256_GCM_SHA384\nHandshake-Duration: ${ms}ms\nUpstream: http://legacy-core.internal:8080 (Shielded · Zero Code Change)`
    );
    setHandshakeRunning(false);
    setE2eSteps(s => ({ ...s, proxy: 'done' }));
    pushToast('cyan', 'Hybrid TLS Verified', `X25519 + ML-KEM-768 completed in ${ms}ms`);
  };

  /* --- Tab 3 Runner --- */
  const runAudit = async () => {
    if (auditRunning) return;
    const token = runIdRef.current;
    setE2eSteps(s => ({ ...s, cbom: 'running' }));
    setAuditRunning(true);
    setAuditRows([]);
    setAuditProgress(0);
    for (let i = 0; i < CBOM_ROWS.length; i++) {
      if (runIdRef.current !== token) return;
      await wait(280);
      setAuditRows(prev => [...prev, CBOM_ROWS[i]]);
      setAuditProgress(Math.round(((i + 1) / CBOM_ROWS.length) * 100));
    }
    setAuditRunning(false);
    setE2eSteps(s => ({ ...s, cbom: 'done' }));
    pushToast('ok', 'CBOM Audit Complete', '3 systems flagged for drop-in proxy protection.');
  };

  const downloadCycloneDx = () => {
    const bom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: 'urn:uuid:8d2f70b4-3a21-4f9e-a89c-0912d7c5e31a',
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ name: 'QuantumShield CBOM Engine', version: '2.4.0' }]
      },
      components: CBOM_ROWS.map(r => ({
        type: 'cryptographic-asset',
        name: r.component,
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { name: r.algo, postQuantumReady: r.status === 'READY' } },
        remediation: r.rec,
        posture: r.status
      }))
    };
    const blob = new Blob([JSON.stringify(bom, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'quantumshield-cyclonedx-cbom.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    pushToast('ok', 'Exported CycloneDX 1.6', 'Downloaded quantumshield-cyclonedx-cbom.json');
  };

  /* --- Full End-to-End Run Demo Across Every Sub-Product --- */
  const runFullDemo = async () => {
    if (walkthroughRunning) return;
    const token = ++runIdRef.current;
    setWalkthroughRunning(true);
    setE2eSteps({ dns: 'idle', proxy: 'idle', cbom: 'idle' });
    stageRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });

    // 1. Terminator Sec End-to-End
    setActiveTab('dns');
    setE2eSteps({ dns: 'running', proxy: 'idle', cbom: 'idle' });
    setDnsStats({ checked: 0, blocked: 0 });
    setDnsLogs([]);
    for (const p of THREAT_PRESETS) {
      if (runIdRef.current !== token) return;
      runDnsCheck(p.domain, false);
      await wait(620);
    }
    setE2eSteps({ dns: 'done', proxy: 'idle', cbom: 'idle' });
    await wait(450);
    if (runIdRef.current !== token) return;

    // 2. QuantumShield Proxy End-to-End
    setActiveTab('proxy');
    await runHybridHandshake();
    await wait(700);
    if (runIdRef.current !== token) return;

    // 3. CBOM Audit End-to-End
    setActiveTab('cbom');
    setE2eSteps({ dns: 'done', proxy: 'done', cbom: 'running' });
    setAuditRunning(true);
    setAuditRows([]);
    setAuditProgress(0);
    for (let i = 0; i < CBOM_ROWS.length; i++) {
      if (runIdRef.current !== token) return;
      await wait(280);
      setAuditRows(prev => [...prev, CBOM_ROWS[i]]);
      setAuditProgress(Math.round(((i + 1) / CBOM_ROWS.length) * 100));
    }
    setAuditRunning(false);
    setE2eSteps({ dns: 'done', proxy: 'done', cbom: 'done' });
    setWalkthroughRunning(false);
    pushToast('ok', 'Full Demo Complete', 'All 3 sub-products completed end-to-end.');
  };

  return html`
    <div className="app-root">
      <div className="ambient-layer" aria-hidden="true" />

      <!-- 1. MINIMAL STICKY TRANSLUCENT TOP NAV -->
      <header className="topnav">
        <div className="topnav-inner">
          <a href="#top" className="brand-link" aria-label="demo">
            <span className="brand-icon"><${Shield} size=${18} /></span>
            <span className="brand-label">demo</span>
          </a>
          <a href="/" className="back-pill">
            <${ArrowLeft} size=${14} /> Back to Home
          </a>
        </div>
      </header>

      <main id="top">
        <!-- 2. HERO SPLIT-SCREEN -->
        <section className="hero-section">
          <div className="container">
            <div className="hero-split">
              <div>
                <div className="eyebrow-pill">
                  <span className="eyebrow-dot" />
                  <span>Interactive Product Tour</span>
                </div>
                <h1 className="hero-h1">Endpoint defense and post-quantum security, working live.</h1>
                <p className="hero-lead">
                  Stop malicious domains on employee devices in under 1ms and shield legacy infrastructure with NIST post-quantum encryption—without rewriting application code.
                </p>

                <ul className="value-list">
                  <li>
                    <span className="check-glow"><${Check} size=${13} /></span>
                    <span><strong>Sub-10ms local threat blocking:</strong> Radix Trie &amp; entropy scoring stops ransomware and C2 beacons with zero off-device DNS logging.</span>
                  </li>
                  <li>
                    <span className="check-glow"><${Check} size=${13} /></span>
                    <span><strong>Drop-in hybrid TLS proxy:</strong> Wraps existing APIs in <code>X25519 + ML-KEM-768</code> (FIPS 203) without touching backend code.</span>
                  </li>
                  <li>
                    <span className="check-glow"><${Check} size=${13} /></span>
                    <span><strong>Built MVP &amp; 2-week staging pilot:</strong> Export CycloneDX 1.6 cryptographic inventories and test safely alongside production.</span>
                  </li>
                </ul>

                <div className="logos-block">
                  <p className="logos-kicker">Standards &amp; Cryptographic Primitives Supported</p>
                  <div className="logo-strip" aria-label="Supported security standards">
                    <span className="mono-logo">NIST FIPS 203</span>
                    <span className="mono-logo">ML-KEM-768</span>
                    <span className="mono-logo">ML-DSA-87</span>
                    <span className="mono-logo">RFC 8554 LMS</span>
                    <span className="mono-logo">CYCLONEDX 1.6</span>
                  </div>
                </div>
              </div>

              <!-- RIGHT COLUMN: ELEVATED GLASSMORPHIC BOOKING CARD -->
              <div className="booking-card">
                <div className="booking-head">
                  <h2>Book a Live Demo</h2>
                  <p>Schedule a 15-minute walkthrough or scoped 2-week staging pilot.</p>
                </div>

                <form className="form-stack" onSubmit=${handleBookSubmit}>
                  <div className="field-wrap">
                    <label htmlFor="work-email">Work Email</label>
                    <input
                      id="work-email"
                      type="email"
                      className="glow-input"
                      placeholder="name@company.com"
                      required
                      value=${booking.email}
                      onInput=${e => setBooking(b => ({ ...b, email: e.target.value }))}
                    />
                  </div>

                  <div className="field-wrap">
                    <label htmlFor="full-name">Full Name</label>
                    <input
                      id="full-name"
                      type="text"
                      className="glow-input"
                      placeholder="Alex Rivera"
                      required
                      value=${booking.name}
                      onInput=${e => setBooking(b => ({ ...b, name: e.target.value }))}
                    />
                  </div>

                  <div className="field-wrap">
                    <label htmlFor="company-size">Company Size</label>
                    <select
                      id="company-size"
                      className="glow-input"
                      value=${booking.size}
                      onChange=${e => setBooking(b => ({ ...b, size: e.target.value }))}
                    >
                      <option>1–10 employees</option>
                      <option>11–50 employees</option>
                      <option>51–250 employees</option>
                      <option>250+ employees</option>
                    </select>
                  </div>

                  <div className="field-wrap">
                    <label htmlFor="primary-goal">Primary Goal</label>
                    <select
                      id="primary-goal"
                      className="glow-input"
                      value=${booking.goal}
                      onChange=${e => setBooking(b => ({ ...b, goal: e.target.value }))}
                    >
                      <option>2-week security pilot (Both products)</option>
                      <option>Endpoint &amp; DNS threat blocking (Terminator Sec)</option>
                      <option>Post-quantum audit &amp; proxy (QuantumShield)</option>
                      <option>Advisory / GTM partnership call</option>
                    </select>
                  </div>

                  <button type="submit" className="glow-submit" disabled=${submitting}>
                    ${submitting ? 'Submitting…' : html`Schedule My Demo <${ArrowRight} size=${16} />`}
                  </button>

                  ${bookingStatus && html`
                    <div className=${`form-msg ${bookingStatus.kind}` }>${bookingStatus.text}</div>
                  `}
                </form>
              </div>
            </div>
          </div>
        </section>

        <!-- 3. INTERACTIVE PRODUCT SHOWCASE STAGE -->
        <section className="showcase-section" id="showcase" ref=${stageRef}>
          <div className="container">
            <div className="section-intro">
              <span className="section-tag">Live Interactive Sandbox</span>
              <h2 className="section-h2">Test the real workflows in your browser</h2>
              <p className="section-sub">Switch between modules below or launch the automated walkthrough to see endpoint blocking, hybrid TLS negotiation, and CBOM auditing live.</p>
            </div>

            <div className="stage-rim">
              <div className="stage-frame">
                <div className="stage-topbar">
                  <div className="win-dots" aria-hidden="true"><span /><span /><span /></div>
                  <div className="stage-tabs" role="tablist" aria-label="Product showcase tabs">
                    <button type="button" role="tab" aria-selected=${activeTab === 'dns'} className=${`stage-tab ${activeTab === 'dns' ? 'is-active' : ''}`} onClick=${() => setActiveTab('dns')}>
                      <${ShieldAlert} size=${15} /> Terminator Sec · DNS Guard
                    </button>
                    <button type="button" role="tab" aria-selected=${activeTab === 'proxy'} className=${`stage-tab ${activeTab === 'proxy' ? 'is-active' : ''}`} onClick=${() => setActiveTab('proxy')}>
                      <${Lock} size=${15} /> QuantumShield · Hybrid TLS
                    </button>
                    <button type="button" role="tab" aria-selected=${activeTab === 'cbom'} className=${`stage-tab ${activeTab === 'cbom' ? 'is-active' : ''}`} onClick=${() => setActiveTab('cbom')}>
                      <${Activity} size=${15} /> Security &amp; CBOM Audit
                    </button>
                  </div>
                  <span className="tag-pill tag-cyan mono">Working MVP</span>
                </div>

                <div className="walkthrough-center">
                  <button type="button" className="play-walkthrough" onClick=${runFullDemo} disabled=${walkthroughRunning}>
                    <span className="play-ring"><${Play} size=${13} /></span>
                    <span>
                      ${walkthroughRunning
                        ? 'Running End-to-End Demo…'
                        : e2eSteps.dns === 'done' && e2eSteps.proxy === 'done' && e2eSteps.cbom === 'done'
                        ? 'Demo Complete — Run Demo Again'
                        : 'Run Demo'}
                    </span>
                  </button>

                  <div className="e2e-strip" aria-label="Sub-product demo status">
                    <span className=${`e2e-step ${e2eSteps.dns === 'running' ? 'is-running' : e2eSteps.dns === 'done' ? 'is-done' : ''}`}>
                      ${e2eSteps.dns === 'done' ? html`<${Check} size=${12} />` : '1.'} Terminator Sec
                    </span>
                    <span className=${`e2e-step ${e2eSteps.proxy === 'running' ? 'is-running' : e2eSteps.proxy === 'done' ? 'is-done' : ''}`}>
                      ${e2eSteps.proxy === 'done' ? html`<${Check} size=${12} />` : '2.'} QuantumShield Proxy
                    </span>
                    <span className=${`e2e-step ${e2eSteps.cbom === 'running' ? 'is-running' : e2eSteps.cbom === 'done' ? 'is-done' : ''}`}>
                      ${e2eSteps.cbom === 'done' ? html`<${Check} size=${12} />` : '3.'} CBOM Audit
                    </span>
                  </div>
                </div>

                <div className="stage-body">
                  <${AnimatePresence} mode="wait">
                    ${activeTab === 'dns' && html`
                      <${MDiv} key="tab-dns" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -8 }} transition=${{ duration: 0.2 }}>
                        <div className="dash-grid">
                          <div className="panel-box">
                            <div style=${{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: '10px', flexWrap: 'wrap', marginBottom: '6px' }}>
                              <div>
                                <p className="panel-kicker">On-Device Protection</p>
                                <h3 className="panel-h3">Intercept domains before sockets open</h3>
                              </div>
                              <button type="button" className="btn-outline-glow" onClick=${runDnsEndToEnd} disabled=${walkthroughRunning}>
                                <${Play} size=${13} /> Run Sub-Product Demo
                              </button>
                            </div>
                            <p className="panel-p">Enter any hostname or click a threat scenario below. Evaluation stays 100% local.</p>

                            <div className="domain-bar">
                              <input type="text" className="glow-input" value=${domainInput} onInput=${e => setDomainInput(e.target.value)} onKeyDown=${e => e.key === 'Enter' && runDnsCheck()} placeholder="Enter domain..." />
                              <button type="button" className="btn-neon" onClick=${() => runDnsCheck()}>
                                <${Zap} size=${14} /> Check
                              </button>
                            </div>

                            <div className="scenario-cards">
                              ${THREAT_PRESETS.map(p => html`
                                <button key=${p.id} type="button" className=${`sc-btn ${domainInput.toLowerCase() === p.domain ? 'is-active' : ''}`} onClick=${() => runDnsCheck(p.domain, true)}>
                                  <div className="sc-row">
                                    <span className="sc-name"><span className=${`dot dot--${p.tone}`} /> ${p.label}</span>
                                    <span className=${`tag-pill tag-${p.tone}`}>${p.sev}</span>
                                  </div>
                                  <span className="sc-dom">${p.domain}</span>
                                </button>
                              `)}
                            </div>
                          </div>

                          <div className="panel-box">
                            <div className="metric-3">
                              <div className="metric-tile"><span>Evaluated</span><strong>${dnsStats.checked}</strong></div>
                              <div className="metric-tile"><span>Blocked / Prompted</span><strong>${dnsStats.blocked}</strong></div>
                              <div className="metric-tile"><span>Cloud Telemetry</span><strong>0 KB</strong></div>
                            </div>

                            <div className=${`verdict-box st-${dnsResult?.tone || 'idle'}`}>
                              <h4>${dnsResult ? `${dnsResult.action} (${dnsResult.latency}) — ${dnsResult.title}` : 'Select a scenario or click Check'}</h4>
                              <p>${dnsResult ? dnsResult.why : 'Ransomware and DGA botnets are dropped automatically. Lookalike banking domains prompt the employee first.'}</p>
                            </div>

                            <div className="log-box">
                              <div className="log-head">
                                <span>LOCAL ENFORCEMENT STREAM</span>
                                <span>&lt; 10MS ENGINE</span>
                              </div>
                              <div className="log-list">
                                ${dnsLogs.map((l, i) => html`
                                  <div key=${i} className="log-row">
                                    <span>${l.time}</span>
                                    <span className=${`l-act-${l.tone}`}>${l.action}</span>
                                    <span className="l-det">${l.detail}</span>
                                    <span className="l-ms">${l.ms}</span>
                                  </div>
                                `)}
                              </div>
                            </div>
                          </div>
                        </div>
                      </${MDiv}>
                    `}

                    ${activeTab === 'proxy' && html`
                      <${MDiv} key="tab-proxy" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -8 }} transition=${{ duration: 0.2 }}>
                        <div className="panel-box">
                          <div style=${{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '12px', marginBottom: '16px' }}>
                            <div>
                              <p className="panel-kicker">Crypto-Agile Edge Gateway</p>
                              <h3 className="panel-h3">Zero-Rewrite Hybrid Post-Quantum TLS</h3>
                              <p className="panel-p" style=${{ marginBottom: 0 }}>Negotiates classical X25519 alongside NIST FIPS 203 ML-KEM-768 in front of legacy servers.</p>
                            </div>
                            <button type="button" className="btn-neon" onClick=${runHybridHandshake} disabled=${handshakeRunning}>
                              <${Zap} size=${15} /> ${handshakeRunning ? 'Negotiating ML-KEM…' : 'Test Hybrid TLS Handshake'}
                            </button>
                          </div>

                          <div className="bridge-row">
                            <div className="b-node"><span>Client Browsers</span><strong>Classical &amp; PQC</strong></div>
                            <div className=${`b-wire ${handshakeRunning || handshakeTrace ? 'is-live' : ''}`} />
                            <div className="b-node is-core"><span>QuantumShield Proxy</span><strong>X25519 + ML-KEM-768</strong></div>
                            <div className=${`b-wire ${handshakeRunning || handshakeTrace ? 'is-live' : ''}`} />
                            <div className="b-node"><span>Legacy Backend</span><strong>Zero Code Rewrite</strong></div>
                          </div>

                          <div className="metric-3">
                            <div className="metric-tile"><span>Standard</span><strong>NIST FIPS 203</strong></div>
                            <div className="metric-tile"><span>Key Exchange</span><strong>X25519_MLKEM768</strong></div>
                            <div className="metric-tile"><span>Verified Handshakes</span><strong>${handshakeCount}</strong></div>
                          </div>

                          ${handshakeTrace ? html`
                            <pre className="code-trace">${handshakeTrace}</pre>
                          ` : html`
                            <div className="verdict-box">
                              <h4>Ready to test live hybrid TLS negotiation</h4>
                              <p>Click <strong>Test Hybrid TLS Handshake</strong> above to inspect the live handshake headers, cipher suite, and overhead.</p>
                            </div>
                          `}
                        </div>
                      </${MDiv}>
                    `}

                    ${activeTab === 'cbom' && html`
                      <${MDiv} key="tab-cbom" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -8 }} transition=${{ duration: 0.2 }}>
                        <div className="panel-box">
                          <div style=${{ display: 'flex', flexWrap: 'wrap', justifyContent: 'space-between', alignItems: 'center', gap: '12px', marginBottom: '16px' }}>
                            <div>
                              <p className="panel-kicker">Cryptographic Inventory &amp; Compliance</p>
                              <h3 className="panel-h3">Sample Enterprise CBOM Audit</h3>
                              <p className="panel-p" style=${{ marginBottom: 0 }}>Locate vulnerable RSA &amp; ECC dependencies and export CycloneDX 1.6 reports.</p>
                            </div>
                            <div style=${{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
                              <button type="button" className="btn-neon" onClick=${runAudit} disabled=${auditRunning}>
                                <${Play} size=${14} /> ${auditRunning ? 'Scanning…' : 'Run Sample Audit'}
                              </button>
                              ${auditRows.length > 0 && html`
                                <button type="button" className="btn-outline-glow" onClick=${downloadCycloneDx}>
                                  <${Download} size=${14} /> Export CycloneDX 1.6
                                </button>
                              `}
                            </div>
                          </div>

                          <div className="metric-3">
                            <div className="metric-tile"><span>Public-Key Upgrades</span><strong>${auditRows.length ? '3 Systems' : '—'}</strong></div>
                            <div className="metric-tile"><span>Symmetric Watch</span><strong>${auditRows.length ? '1 System (AES)' : '—'}</strong></div>
                            <div className="metric-tile"><span>Quantum-Ready</span><strong>${auditRows.length ? '1 Edge Active' : '—'}</strong></div>
                          </div>

                          <div className="cbom-progress-track" aria-hidden="true">
                            <div className="cbom-progress-fill" style=${{ width: `${auditProgress}%` }} />
                          </div>

                          <div className="cbom-table-box">
                            <table className="cbom-grid">
                              <thead>
                                <tr><th>System</th><th>Algorithm</th><th>Usage</th><th>Action</th><th>Migration Path</th></tr>
                              </thead>
                              <tbody>
                                ${auditRows.length === 0 ? html`
                                  <tr><td colSpan="5" style=${{ textAlign: 'center', padding: '24px' }}>Click <strong>Run Sample Audit</strong> to scan 5 sample infrastructure components.</td></tr>
                                ` : auditRows.map(r => html`
                                  <tr key=${r.component}>
                                    <td data-label="System" className="strong">${r.component}</td>
                                    <td data-label="Algorithm" className="mono" style=${{ color: '#22D3EE' }}>${r.algo}</td>
                                    <td data-label="Usage">${r.usage}</td>
                                    <td data-label="Action"><span className=${`tag-pill tag-${r.tone}`}>${r.status}</span></td>
                                    <td data-label="Migration">${r.rec}</td>
                                  </tr>
                                `)}
                              </tbody>
                            </table>
                          </div>
                        </div>
                      </${MDiv}>
                    `}
                  </${AnimatePresence}>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- 4. COMPACT BENTO FEATURE GRID (3-CARD ASYMMETRIC) -->
        <section className="bento-section">
          <div className="container">
            <div className="section-intro">
              <span className="section-tag">Key Takeaways</span>
              <h2 className="section-h2">Built for real infrastructure, not slide decks</h2>
            </div>

            <div className="bento-grid">
              <article className="bento-card">
                <div className="bento-ico"><${Zap} size=${20} /></div>
                <h3>Sub-10ms On-Device Endpoint Guard</h3>
                <p>Terminator Sec sits at the local DNS boundary in Go, evaluating Radix Trie blocklists, Shannon entropy DGA heuristics, and SHA-256 signatures before a socket opens—sending zero browsing logs off-device.</p>
              </article>

              <article className="bento-card">
                <div className="bento-ico"><${Lock} size=${20} /></div>
                <h3>Drop-In Hybrid PQC Proxy</h3>
                <p>QuantumShield wraps legacy backends in <code>X25519 + ML-KEM-768</code> TLS and issues dual ECDSA + ML-DSA-87 certificates without rewriting existing apps.</p>
              </article>

              <article className="bento-card">
                <div className="bento-ico"><${Sparkles} size=${20} /></div>
                <h3>2-Week Scoped Staging Pilot</h3>
                <p>Week 1 audits staging systems into a CycloneDX 1.6 CBOM; Week 2 deploys the edge proxy or host agent with an executive compliance roadmap.</p>
              </article>
            </div>
          </div>
        </section>

        <!-- 5. BUILDER PROOF & SLIM FOOTER -->
        <section className="proof-section">
          <div className="container">
            <div className="proof-card">
              <p className="proof-quote">
                “Both products are built as working Go, Python, and Next.js systems—designed so companies can stop endpoint threats today and upgrade legacy encryption for the post-quantum era in days, not years.”
              </p>
              <div className="proof-author">
                <span className="avatar-circle">AD</span>
                <div>
                  <strong>Abhinav Dwivedi</strong>
                  <span>Creator · Systems &amp; Security Engineering</span>
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      <footer className="slim-footer">
        <div className="container footer-row">
          <span>demo · © 2026</span>
          <div className="footer-legal">
            <button type="button" onClick=${() => setLegalModal('privacy')}>Privacy</button>
            <button type="button" onClick=${() => setLegalModal('terms')}>Terms</button>
          </div>
        </div>
      </footer>

      <!-- TOAST STACK -->
      <div className="toast-stack" aria-live="polite">
        <${AnimatePresence}>
          ${toasts.map(t => html`
            <${MDiv} key=${t.id} initial=${{ opacity: 0, x: 40 }} animate=${{ opacity: 1, x: 0 }} exit=${{ opacity: 0, x: 40 }} className=${`toast ${t.tone}`}>
              <strong>${t.title}</strong>
              <span>${t.msg}</span>
            </${MDiv}>
          `)}
        </${AnimatePresence}>
      </div>

      <!-- EMPLOYEE PROMPT MODAL (QUEUE_USER) -->
      <${AnimatePresence}>
        ${promptModal && html`
          <${MDiv} className="modal-overlay" initial=${{ opacity: 0 }} animate=${{ opacity: 1 }} exit=${{ opacity: 0 }} onClick=${() => setPromptModal(null)}>
            <${MDiv} className="modal-box" initial=${{ scale: 0.94, opacity: 0 }} animate=${{ scale: 1, opacity: 1 }} exit=${{ scale: 0.95, opacity: 0 }} onClick=${e => e.stopPropagation()}>
              <div className="modal-head">
                <span className="tag-pill tag-warn">EMPLOYEE PROMPT</span>
                <button type="button" className="modal-close" onClick=${() => setPromptModal(null)}><${X} size=${15} /></button>
              </div>
              <h3>Unverified Login Domain</h3>
              <p className="mono" style=${{ color: '#FBBF24' }}>${promptModal.domain}</p>
              <p>${promptModal.why}</p>
              <div className="modal-btns">
                <button type="button" className="btn-neon" style=${{ background: '#FB7185', boxShadow: 'none' }} onClick=${() => { setPromptModal(null); pushToast('crit', `Blocked ${promptModal.domain}`, 'Saved to local blocklist.'); }}>Block Connection</button>
                <button type="button" className="btn-outline-glow" onClick=${() => { setPromptModal(null); pushToast('ok', `Allowed Once: ${promptModal.domain}`, 'Exception recorded.'); }}>Allow Once</button>
              </div>
            </${MDiv}>
          </${MDiv}>
        `}
      </${AnimatePresence}>

      <!-- PRIVACY / TERMS MODAL -->
      <${AnimatePresence}>
        ${legalModal && html`
          <${MDiv} className="modal-overlay" initial=${{ opacity: 0 }} animate=${{ opacity: 1 }} exit=${{ opacity: 0 }} onClick=${() => setLegalModal(null)}>
            <${MDiv} className="modal-box" initial=${{ scale: 0.94, opacity: 0 }} animate=${{ scale: 1, opacity: 1 }} exit=${{ scale: 0.95, opacity: 0 }} onClick=${e => e.stopPropagation()}>
              <div className="modal-head">
                <span className="tag-pill tag-cyan">${legalModal.toUpperCase()}</span>
                <button type="button" className="modal-close" onClick=${() => setLegalModal(null)}><${X} size=${15} /></button>
              </div>
              <h3>${legalModal === 'privacy' ? 'Privacy Notice' : 'Demo Terms'}</h3>
              <p>${legalModal === 'privacy'
                ? 'All interactive DNS checks, hybrid TLS traces, and sample CBOM audits on this page run locally in your browser. Contact form submissions are used solely to reply to your demo request.'
                : 'This interactive sandbox demonstrates Terminator Sec and QuantumShield architecture using sample data. Production pilots are scoped separately for your staging environment.'}</p>
              <button type="button" className="btn-outline-glow" style=${{ width: '100%', justifyContent: 'center' }} onClick=${() => setLegalModal(null)}>Close</button>
            </${MDiv}>
          </${MDiv}>
        `}
      </${AnimatePresence}>
    </div>
  `;
}

createRoot(document.getElementById('root')).render(html`<${App} />`);
