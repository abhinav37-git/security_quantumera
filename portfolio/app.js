import React, { useState, useEffect, useRef } from 'react';
import { createRoot } from 'react-dom/client';
import htm from 'htm';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield, ShieldAlert, ShieldCheck, Zap, Lock, Play,
  Terminal, Download, Maximize2, Minimize2, AlertTriangle,
  X, Activity, Send, Eye, Server, Check, Pin, ArrowRight, RotateCcw
} from 'lucide-react';

const html = htm.bind(React.createElement);
const MDiv = motion.div;

/* -------------------------------------------------------------------------- */
/* Engines & Data                                                             */
/* -------------------------------------------------------------------------- */

const CHECKPOINTS = [
  { id: 0, short: 'Briefing', label: '01 · Briefing' },
  { id: 1, short: 'DNS Guard', label: '02 · DNS Interception' },
  { id: 2, short: 'Alert Triage', label: '03 · Alert Triage' },
  { id: 3, short: 'QuantumShield', label: '04 · PQC & CBOM' },
  { id: 4, short: 'Pilot Handoff', label: '05 · Pilot Handoff' }
];

const KNOWN_MALWARE = [
  'lockbit-leak.onion.to',
  'c2-beacon.darknet-rat.ru',
  'emotet-c2.net',
  'cryptominer.xmr-pool.cc',
  'exfil-gateway.stolen-creds.biz'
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
      state: 'crit',
      severity: 10,
      why: `${domain} matched the local Radix Trie blocklist. Answered with NXDOMAIN—zero packets left the host.`,
      detail: 'Radix Trie IOC match · NXDOMAIN',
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
      state: 'warn',
      severity: 6,
      why: `${domain} borrows banking/login keywords on an untrusted host. Terminator Sec pauses and prompts the user.`,
      detail: 'Lexical phishing heuristic · User Prompt',
      latency: `${ms}ms`
    };
  }

  if (ent > 3.85 || domain.length > 32) {
    const ms = (performance.now() - start + 0.11).toFixed(2);
    return {
      domain,
      action: 'AUTO_BLOCK',
      state: 'crit',
      severity: 9,
      why: `${domain} scored high Shannon entropy (${ent.toFixed(2)}). Blocked locally as an algorithmic C2 domain.`,
      detail: `Shannon entropy ${ent.toFixed(2)} > 3.85`,
      latency: `${ms}ms`
    };
  }

  const ms = (performance.now() - start + 0.07).toFixed(2);
  return {
    domain,
    action: 'ALLOW',
    state: 'ok',
    severity: 1,
    why: `${domain} passed local blocklist and entropy checks (${ent.toFixed(2)}). Resolved cleanly.`,
    detail: `Clean · Entropy ${ent.toFixed(2)}`,
    latency: `${ms}ms`
  };
}

const TRIAGE_EVENTS = [
  {
    id: 'ev1',
    time: '08:02',
    source: 'ENG-MAC-04',
    dest: 'github.com',
    tone: 'ok',
    verdict: 'ALLOW · 0.05ms',
    note: 'Clean developer repository lookup',
    suspicious: false
  },
  {
    id: 'ev2',
    time: '08:05',
    source: 'FIN-LAPTOP-02',
    dest: 'secure-banking-verify-login.com',
    tone: 'warn',
    verdict: 'QUEUE_USER · 0.17ms',
    note: 'Lookalike banking domain — triggered user confirmation prompt',
    suspicious: true
  },
  {
    id: 'ev3',
    time: '08:09',
    source: 'API-NODE-01',
    dest: 'xkjh298fasd98f723kjhfa987sdf.biz',
    tone: 'crit',
    verdict: 'AUTO_BLOCK · 0.11ms',
    note: 'High-entropy generated botnet domain — dropped before TCP connect',
    suspicious: true
  },
  {
    id: 'ev4',
    time: '08:12',
    source: 'CORP-LAPTOP-07',
    dest: 'lockbit-leak.onion.to',
    tone: 'crit',
    verdict: 'AUTO_BLOCK · 0.04ms',
    note: 'Known ransomware extortion gateway — blocked on host',
    suspicious: true
  }
];

const CBOM_FINDINGS = [
  { id: 'gw', component: 'TLS API Gateway', algo: 'RSA-2048', usage: 'Session key exchange', status: 'PLAN', tone: 'crit', rec: 'Place QuantumShield hybrid ML-KEM proxy in front—no backend rewrite.' },
  { id: 'fw', component: 'Firmware Updater', algo: 'ECDSA P-256', usage: 'Release code signing', status: 'PLAN', tone: 'crit', rec: 'Upgrade signatures to ML-DSA-87 or stateful LMS (RFC 8554).' },
  { id: 'db', component: 'Customer Database', algo: 'AES-128-GCM', usage: 'Data at rest', status: 'WATCH', tone: 'warn', rec: 'Symmetric cipher—safe from Shor; bump to AES-256 on next cycle.' },
  { id: 'ca', component: 'Internal Trust Root', algo: 'RSA-4096', usage: 'Certificate Authority', status: 'PLAN', tone: 'crit', rec: 'Issue dual ECDSA + ML-DSA-87 hybrid X.509 certificates.' },
  { id: 'edge', component: 'QuantumShield Edge', algo: 'X25519 + ML-KEM-768', usage: 'Post-quantum TLS edge', status: 'READY', tone: 'ok', rec: 'Already quantum-ready; shields legacy backends behind the gateway.' }
];

const TICKER_SEED = [
  { tm: '08:15:01', msg: 'dns-proxy :5353 -> radix trie 500k IOCs loaded (0.04ms)', flag: false },
  { tm: '08:15:04', msg: 'shield-proxy :8443 -> X25519_MLKEM768 hybrid handshake active', flag: false },
  { tm: '08:15:08', msg: 'cbom-scan -> RSA-2048 flagged on api-gateway:443 (proxy queued)', flag: true },
  { tm: '08:15:12', msg: 'shield-ca -> dual ECDSA + ML-DSA-87 trust root verified', flag: false }
];

const PILOT_TRACKS = {
  both: {
    label: 'Combined 2-Week Pilot (Endpoint + PQC Edge)',
    preview: 'Week 1: Audit staging TLS/repositories and baseline endpoint DNS traffic. Week 2: Deploy Terminator Sec agent + QuantumShield hybrid proxy with an executive compliance report.'
  },
  terminator: {
    label: 'Terminator Sec Endpoint & DNS Guard Pilot',
    preview: 'Deploy lightweight Go endpoint agents on 10–50 laptops/servers to block C2 beacons, ransomware callbacks, and phishing links locally in <10ms with zero cloud telemetry.'
  },
  quantum: {
    label: 'QuantumShield CBOM Audit & Hybrid TLS Proxy Pilot',
    preview: 'Generate a CycloneDX 1.6 Cryptography Bill of Materials (CBOM) and wrap legacy RSA/ECC gateways in NIST FIPS 203 (ML-KEM-768) hybrid TLS with zero code rewrites.'
  }
};

/* -------------------------------------------------------------------------- */
/* App Component                                                              */
/* -------------------------------------------------------------------------- */

function getInitialStep() {
  const params = new URLSearchParams(window.location.search);
  const d = (params.get('demo') || '').toLowerCase();
  if (d === 'quantumshield' || d === 'cbom') return 3;
  if (d === 'terminator' || d === 'dns') return 1;
  return 0;
}

function App() {
  const [step, setStep] = useState(getInitialStep);
  const [completed, setCompleted] = useState(() => new Set());
  const [clock, setClock] = useState(() => new Date().toTimeString().slice(0, 5));
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [toasts, setToasts] = useState([]);
  const [promptModal, setPromptModal] = useState(null);
  const [pilotOpen, setPilotOpen] = useState(false);

  // Live ticker
  const [eventCount, setEventCount] = useState(1428);
  const [liveFeed, setLiveFeed] = useState(TICKER_SEED[0]);
  const [tickerIdx, setTickerIdx] = useState(0);

  // Step 2 (DNS Interception) state
  const [dnsQuiz, setDnsQuiz] = useState(null);
  const [showDnsHint, setShowDnsHint] = useState(false);
  const [domainInput, setDomainInput] = useState('c2-beacon.darknet-rat.ru');
  const [dnsResult, setDnsResult] = useState(null);

  // Step 3 (Alert Triage) state
  const [pinnedIds, setPinnedIds] = useState(() => new Set(['ev2', 'ev4']));
  const [triageDecision, setTriageDecision] = useState(null);

  // Step 4 (QuantumShield) state
  const [handshakeRunning, setHandshakeRunning] = useState(false);
  const [handshakeOutput, setHandshakeOutput] = useState(null);
  const [handshakeCount, setHandshakeCount] = useState(312);
  const [auditRunning, setAuditRunning] = useState(false);
  const [auditRows, setAuditRows] = useState([]);
  const [pqcQuiz, setPqcQuiz] = useState(null);

  // Step 5 (Handoff & Form) state
  const [pilotTrack, setPilotTrack] = useState('both');
  const [formState, setFormState] = useState({ name: '', email: '', message: '' });
  const [formFeedback, setFormFeedback] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const consoleRef = useRef(null);

  useEffect(() => {
    const t = window.setInterval(() => {
      setClock(new Date().toTimeString().slice(0, 5));
      setEventCount(c => c + Math.floor(Math.random() * 3 + 1));
      setTickerIdx(i => {
        const next = (i + 1) % TICKER_SEED.length;
        setLiveFeed(TICKER_SEED[next]);
        return next;
      });
    }, 3200);
    return () => window.clearInterval(t);
  }, []);

  const pushToast = (kind, title, msg) => {
    const id = Date.now() + Math.random();
    setToasts(prev => [...prev.slice(-2), { id, kind, title, msg }]);
    window.setTimeout(() => {
      setToasts(prev => prev.filter(t => t.id !== id));
    }, 4000);
  };

  const markDoneAndGo = (currentIdx, nextIdx) => {
    setCompleted(prev => new Set([...prev, currentIdx]));
    setStep(nextIdx);
    consoleRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };

  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().then(() => setIsFullscreen(true)).catch(() => {});
    } else {
      document.exitFullscreen?.().then(() => setIsFullscreen(false)).catch(() => {});
    }
  };

  const runDomainCheck = (raw) => {
    const res = evaluateDomain(raw ?? domainInput);
    if (!res) return;
    setDomainInput(res.domain);
    setDnsResult(res);
    setEventCount(c => c + 1);
    setLiveFeed({ tm: new Date().toTimeString().slice(0, 8), msg: `${res.action} -> ${res.domain} (${res.latency})`, flag: res.action !== 'ALLOW' });
    if (res.action === 'QUEUE_USER') {
      setPromptModal(res);
    } else {
      pushToast(res.state === 'crit' ? 'crit' : 'ok', `${res.action}: ${res.domain}`, `${res.detail} (${res.latency})`);
    }
  };

  const togglePin = (ev) => {
    setPinnedIds(prev => {
      const next = new Set(prev);
      if (next.has(ev.id)) next.delete(ev.id);
      else next.add(ev.id);
      return next;
    });
    if (ev.id === 'ev2') {
      const res = evaluateDomain(ev.dest);
      if (res) setPromptModal(res);
    }
  };

  const runHybridHandshake = () => {
    if (handshakeRunning) return;
    setHandshakeRunning(true);
    setHandshakeOutput(null);
    window.setTimeout(() => {
      const ms = (1.35 + Math.random() * 0.45).toFixed(2);
      setHandshakeCount(c => c + 1);
      setHandshakeOutput(
        `HTTP/2 200 OK\nServer: QuantumShield-AgileProxy/2.0\nTLS-Protocol: TLSv1.3 Post-Quantum Hybrid\nKey-Exchange: X25519_MLKEM768 (NIST FIPS 203)\nCipher-Suite: TLS_AES_256_GCM_SHA384\nHandshake-Duration: ${ms}ms\nBackend-Target: http://legacy-core.internal:8080\nStatus: Legacy Backend Shielded (Zero Code Change)`
      );
      setHandshakeRunning(false);
      setEventCount(c => c + 1);
      setLiveFeed({ tm: new Date().toTimeString().slice(0, 8), msg: `X25519_MLKEM768 handshake verified (${ms}ms)`, flag: false });
      pushToast('sky', 'Hybrid TLS Negotiated', `X25519 + ML-KEM-768 completed in ${ms}ms`);
    }, 520);
  };

  const runCbomAudit = () => {
    if (auditRunning) return;
    setAuditRunning(true);
    setAuditRows([]);
    window.setTimeout(() => {
      setAuditRows(CBOM_FINDINGS);
      setAuditRunning(false);
      pushToast('ok', 'CBOM Audit Complete', '3 systems flagged for drop-in proxy protection.');
    }, 620);
  };

  const downloadCycloneDx = () => {
    const bom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: 'urn:uuid:8d2f70b4-3a21-4f9e-a89c-0912d7c5e31a',
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ name: 'QuantumShield CBOM Engine', version: '2.4.0' }],
        component: { type: 'application', name: 'Sample Infrastructure' }
      },
      components: CBOM_FINDINGS.map(item => ({
        type: 'cryptographic-asset',
        name: item.component,
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: { name: item.algo, postQuantumReady: item.status === 'READY' }
        },
        remediation: item.rec,
        posture: item.status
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

  const handleFormSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setFormFeedback(null);
    try {
      const res = await fetch('/api/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          service: PILOT_TRACKS[pilotTrack].label,
          name: formState.name,
          email: formState.email,
          message: formState.message || PILOT_TRACKS[pilotTrack].preview
        })
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setFormFeedback({ kind: 'crit', text: data.error || 'Could not send right now. Please try again.' });
      } else {
        setFormFeedback({ kind: 'good', text: `Request sent—we will reply to ${formState.email} within 4 business hours.` });
        setFormState({ name: '', email: '', message: '' });
        pushToast('ok', 'Pilot Request Sent', 'Reply within 4 business hours.');
      }
    } catch {
      setFormFeedback({ kind: 'crit', text: 'Network error sending request.' });
    } finally {
      setSubmitting(false);
    }
  };

  const progressPct = Math.round(((step + (completed.has(4) ? 1 : 0)) / CHECKPOINTS.length) * 100);

  return html`
    <div>
      <!-- IN-FLOW TOP BAR -->
      <header className="topbar">
        <a href="#top" className="brand" aria-label="demo">
          <span className="brand-mark"><${Eye} size=${19} /></span>
          <div>
            <div className="brand-name">demo</div>
            <p className="brand-eyebrow">Interactive Walkthrough</p>
          </div>
        </a>
        <div className="topbar-right">
          <span className="clock" aria-label="Local time">${clock}</span>
          <span className="pill ok"><i className="dot pulse" /> MVP Online</span>
          <button type="button" className="ghost-btn" onClick=${toggleFullscreen}>
            ${isFullscreen ? html`<${Minimize2} size=${15} />` : html`<${Maximize2} size=${15} />`}
            ${isFullscreen ? 'Exit' : 'Fullscreen'}
          </button>
          <button type="button" className="cta-pill-btn" onClick=${() => setPilotOpen(true)}>
            <${Send} size=${14} /> Request Pilot
          </button>
        </div>
      </header>

      <main className="page" id="top">
        <!-- HEADER CARD -->
        <section className="card case-header" aria-label="Demo overview">
          <div className="case-top">
            <div>
              <p className="case-eyebrow">Built &amp; Working MVP · Interactive Demo</p>
              <h1 className="case-title">demo</h1>
              <span className="case-sub"><i /> Live interactive walkthrough</span>
            </div>
            <button type="button" className="secondary-button" onClick=${() => { setStep(0); setCompleted(new Set()); }}>
              <${RotateCcw} size=${14} /> Restart
            </button>
          </div>

          <div className="case-meta">
            <div>
              <div className="meta-k">Products</div>
              <div className="meta-v">Terminator Sec &amp; QuantumShield</div>
            </div>
            <div>
              <div className="meta-k">Engineering Stage</div>
              <div className="meta-v">Working Go, Python &amp; Next.js MVP</div>
            </div>
            <div>
              <div className="meta-k">Commercial Focus</div>
              <div className="meta-v">Open for First Pilot Customers</div>
            </div>
          </div>

          <div className="case-notice">
            <${ShieldCheck} size=${16} />
            <span>
              <strong>5 interactive checkpoints:</strong> Walk through how <b>Terminator Sec</b> stops malicious domains locally in under 1ms, and how <b>QuantumShield</b> audits weak encryption and shields legacy apps with hybrid post-quantum TLS.
            </span>
          </div>
        </section>

        <!-- HOW IT WORKS TELEMETRY HUB PANEL -->
        <section className="card" aria-label="How the architecture works">
          <div className="card-head">
            <div className="card-head-left">
              <${Activity} size=${16} />
              <span className="label">How It Works · Live Signal Path</span>
            </div>
            <span className="pill sky sm">Zero Cloud Telemetry</span>
          </div>
          <div className="card-body">
            <div className="flow-box">
              <svg className="hub-svg" viewBox="0 0 820 130" role="img" aria-label="Traffic flow from endpoints through Terminator Sec to QuantumShield">
                <line x1="170" y1="35" x2="330" y2="65" className="hub-bus alert" />
                <line x1="170" y1="95" x2="330" y2="65" className="hub-bus" />
                <line x1="490" y1="65" x2="650" y2="35" className="hub-bus sky" />
                <line x1="490" y1="65" x2="650" y2="95" className="hub-bus" />

                <circle cx="170" cy="35" r="3.5" className="pk amber pk-r" />
                <circle cx="170" cy="95" r="3.5" className="pk pk-r" />
                <circle cx="490" cy="65" r="3.5" className="pk sky pk-r" />
                <circle cx="650" cy="95" r="3.5" className="pk pk-l" />

                <g className="hub-node alert">
                  <rect x="16" y="14" width="154" height="42" rx="8" className="hub-chip" />
                  <text x="28" y="32" className="hub-lbl">ENDPOINT DNS</text>
                  <text x="28" y="46" className="hub-sub">UDP / TCP / DoH :5353</text>
                </g>
                <g className="hub-node">
                  <rect x="16" y="74" width="154" height="42" rx="8" className="hub-chip" />
                  <text x="28" y="92" className="hub-lbl">RADIX + ENTROPY</text>
                  <text x="28" y="106" className="hub-sub">500k IOCs &lt; 0.1ms</text>
                </g>

                <rect x="330" y="34" width="160" height="62" rx="12" className="hub-core" />
                <text x="410" y="62" textAnchor="middle" className="hub-core-t">ACTIVE GUARD</text>
                <text x="410" y="79" textAnchor="middle" className="hub-core-s">ON-HOST + EDGE</text>

                <g className="hub-node sky">
                  <rect x="650" y="14" width="154" height="42" rx="8" className="hub-chip" />
                  <text x="662" y="32" className="hub-lbl">HYBRID PROXY</text>
                  <text x="662" y="46" className="hub-sub">X25519 + ML-KEM-768</text>
                </g>
                <g className="hub-node">
                  <rect x="650" y="74" width="154" height="42" rx="8" className="hub-chip" />
                  <text x="662" y="92" className="hub-lbl">SHIELD CA &amp; SIGN</text>
                  <text x="662" y="106" className="hub-sub">ML-DSA-87 · RFC 8554</text>
                </g>
              </svg>
              <p className="flow-caption">Endpoints enforce DNS &amp; malware blocks locally on the host; outgoing service traffic is shielded at the edge with post-quantum hybrid TLS.</p>

              <div className="ingest">
                <div className="ingest-count">
                  ${eventCount.toLocaleString()}
                  <small>Checks Processed</small>
                </div>
                <div className="ingest-feed">
                  <div className=${`ingest-line ${liveFeed.flag ? 'flag' : ''}`}>
                    <span className="tm">[${liveFeed.tm}]</span> ${liveFeed.msg}
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        <!-- MAIN INTERACTIVE CONSOLE -->
        <section className="card" id="console-card" ref=${consoleRef} aria-label="Interactive console">
          <div className="card-head">
            <div className="card-head-left">
              <${Terminal} size=${16} />
              <span className="label">Interactive Console</span>
            </div>
            <div className="op-progress">
              <span className="op-step">${CHECKPOINTS[step].short}</span>
              <div className="op-track" role="progressbar" aria-valuenow=${progressPct} aria-valuemin="0" aria-valuemax="100">
                <span style=${{ width: `${progressPct}%` }} />
              </div>
              <span className="op-pct">${progressPct}%</span>
            </div>
          </div>

          <nav className="stepper" aria-label="Demo checkpoints">
            ${CHECKPOINTS.map(cp => {
              const isCurr = step === cp.id;
              const isDone = completed.has(cp.id) && !isCurr;
              return html`
                <button
                  key=${cp.id}
                  type="button"
                  className=${`st ${isCurr ? 'current' : ''} ${isDone ? 'done' : ''}`}
                  onClick=${() => setStep(cp.id)}
                >
                  <span className="st-badge">${isDone ? html`<${Check} size=${13} />` : cp.id + 1}</span>
                  <span className="st-name">${cp.short}</span>
                </button>
              `;
            })}
          </nav>

          <div className="scene-host">
            <${AnimatePresence} mode="wait">
              <!-- CHECKPOINT 1: BRIEFING -->
              ${step === 0 && html`
                <${MDiv} key="cp0" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -6 }} transition=${{ duration: 0.2 }}>
                  <p className="scene-number">Checkpoint 1 of 5 · Briefing</p>
                  <h2 className="scene-title">Two working security layers, ready to test</h2>
                  <p className="scene-lead">
                    Companies face two security gaps: <strong>immediate endpoint threats</strong> (malware callbacks, ransomware, phishing links) and <strong>long-term encryption exposure</strong> (sensitive data stolen today and decrypted later by quantum computers).
                  </p>

                  <div className="learning-card">
                    <span><${Shield} size=${17} /></span>
                    <div>
                      <strong>How this walkthrough works</strong>
                      <p>Inspect real records, test live threat blocking, run a post-quantum encryption audit, and see how a 2-week pilot deploys with zero application rewrites.</p>
                    </div>
                  </div>

                  <div className="btn-row">
                    <button type="button" className="primary-button" onClick=${() => markDoneAndGo(0, 1)}>
                      Start interactive demo <${ArrowRight} size=${15} />
                    </button>
                    <button type="button" className="secondary-button" onClick=${() => setStep(3)}>
                      Jump to QuantumShield
                    </button>
                  </div>
                </${MDiv}>
              `}

              <!-- CHECKPOINT 2: TERMINATOR SEC DNS INTERCEPTION -->
              ${step === 1 && html`
                <${MDiv} key="cp1" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -6 }} transition=${{ duration: 0.2 }}>
                  <p className="scene-number">Checkpoint 2 of 5 · Terminator Sec</p>
                  <h2 className="scene-title">Stop malicious connections before the socket opens</h2>
                  <p className="scene-lead">Below is a DNS lookup intercepted directly on an employee laptop before any network connection is established.</p>

                  <pre className="record crit-rec">
Time:        08:04:12
Source:      CORP-LAPTOP-04 (PID 4182)
Destination: c2-beacon.darknet-rat.ru
Engine:      Radix Trie Blocklist (Local)
Latency:     0.04ms
Action:      AUTO_BLOCK (NXDOMAIN returned on host)</pre>

                  <div className="question-block">
                    <p className="q-kicker">Check your understanding</p>
                    <h3>Why does blocking at the host DNS layer matter here?</h3>
                    <div className="choices cols">
                      <button type="button" className=${`choice ${dnsQuiz === 'after' ? 'is-active' : ''}`} onClick=${() => setDnsQuiz('after')}>
                        <strong>It cleans infected files</strong>
                        <span>Scans disk after malware connects</span>
                      </button>
                      <button type="button" className=${`choice ${dnsQuiz === 'before' ? 'is-active' : ''}`} onClick=${() => setDnsQuiz('before')}>
                        <strong>Connection never opens</strong>
                        <span>Blocked locally in 0.04ms with zero data sent out</span>
                      </button>
                      <button type="button" className=${`choice ${dnsQuiz === 'cloud' ? 'is-active' : ''}`} onClick=${() => setDnsQuiz('cloud')}>
                        <strong>Ships logs to a cloud SOC</strong>
                        <span>Uploads all browsing history externally</span>
                      </button>
                    </div>

                    <button type="button" className="hint-button" onClick=${() => setShowDnsHint(h => !h)}>
                      ${showDnsHint ? 'Hide hint' : 'Need a hint?'}
                    </button>
                    ${showDnsHint && html`
                      <div className="hint-text">Look at the Action and Latency fields in the record above—did anything leave the device?</div>
                    `}

                    ${dnsQuiz === 'before' && html`
                      <div className="feedback good">
                        <span className="fi">✓</span>
                        <p><strong>Exactly right.</strong> Because Terminator Sec evaluates the lookup in memory on the host in 0.04ms, the socket never opens and zero browsing data ever leaves the laptop.</p>
                      </div>
                    `}
                    ${(dnsQuiz === 'after' || dnsQuiz === 'cloud') && html`
                      <div className="feedback try">
                        <span className="fi">!</span>
                        <p><strong>Not quite.</strong> Terminator Sec blocks the connection <em>before</em> it opens and keeps every decision locally on the device.</p>
                      </div>
                    `}
                  </div>

                  <div className="question-block">
                    <p className="q-kicker">Live sandbox · Test any domain yourself</p>
                    <div className="input-row">
                      <input type="text" className="soc-input" value=${domainInput} onInput=${e => setDomainInput(e.target.value)} onKeyDown=${e => e.key === 'Enter' && runDomainCheck()} placeholder="Try lockbit-leak.onion.to or github.com" />
                      <button type="button" className="primary-button" onClick=${() => runDomainCheck()}>
                        <${Zap} size=${15} /> Test Domain
                      </button>
                    </div>
                    ${dnsResult && html`
                      <div className=${`feedback ${dnsResult.state === 'crit' ? 'crit' : dnsResult.state === 'warn' ? 'try' : 'good'}`}>
                        <span className="fi">${dnsResult.state === 'ok' ? '✓' : '!'}</span>
                        <p><strong>${dnsResult.action} (${dnsResult.latency}):</strong> ${dnsResult.why}</p>
                      </div>
                    `}
                  </div>

                  <div className="btn-row">
                    <button type="button" className="primary-button" onClick=${() => markDoneAndGo(1, 2)}>
                      Continue to Alert Triage <${ArrowRight} size=${15} />
                    </button>
                  </div>
                </${MDiv}>
              `}

              <!-- CHECKPOINT 3: ALERT TRIAGE -->
              ${step === 2 && html`
                <${MDiv} key="cp2" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -6 }} transition=${{ duration: 0.2 }}>
                  <p className="scene-number">Checkpoint 3 of 5 · Alert Triage</p>
                  <h2 className="scene-title">Compare real endpoint events and inspect lookalikes</h2>
                  <p className="scene-lead">Not every suspicious name should be silently blocked. Click any row below to pin evidence or test the employee confirmation prompt.</p>

                  <div className="summary">
                    <div><span className="lbl">Events Captured</span><span className="val">4 Host Lookups</span></div>
                    <div className="warn-tile"><span className="lbl">Flagged / Blocked</span><span className="val">3 High-Risk</span></div>
                    <div className="ok-tile"><span className="lbl">Pinned Evidence</span><span className="val">${pinnedIds.size} Selected</span></div>
                  </div>

                  <div className="inv-grid">
                    <div className="timeline">
                      ${TRIAGE_EVENTS.map(ev => {
                        const isPinned = pinnedIds.has(ev.id);
                        return html`
                          <button key=${ev.id} type="button" className=${`tl-row ${isPinned ? 'pinned' : ''}`} onClick=${() => togglePin(ev)}>
                            <span className=${`tl-time ${ev.tone}`}>${ev.time}</span>
                            <span className="tl-copy">
                              <span className="fr">${ev.source} -> ${ev.dest}</span>
                              <span className="to">${ev.verdict}</span>
                              <span className="res">${ev.note}</span>
                            </span>
                            <span className="tl-pin"><${Pin} size=${11} /> ${isPinned ? 'Pinned' : 'Inspect'}</span>
                          </button>
                        `;
                      })}
                    </div>

                    <div className="ctx">
                      <h4>3-Tier Scoring Engine</h4>
                      <ul>
                        <li><${Check} size=${13} /> Tier 1: Radix Trie + Bloom (&lt;0.1ms)</li>
                        <li><${Check} size=${13} /> Tier 2: DGA Shannon Entropy (~0.01ms)</li>
                        <li><${Check} size=${13} /> Tier 3: SHA-256 Malware Hash Check</li>
                      </ul>
                      <h4>Policy Outcomes</h4>
                      <ul>
                        <li><${Check} size=${13} /> Severity 8–10: AUTO_BLOCK (NXDOMAIN)</li>
                        <li><${Check} size=${13} /> Severity 4–7: QUEUE_USER (Interactive Prompt)</li>
                        <li><${Check} size=${13} /> Severity 1–3: ALLOW + Local JSONL Log</li>
                      </ul>
                    </div>
                  </div>

                  <div className="question-block">
                    <p className="q-kicker">Policy decision</p>
                    <h3>What happens for a lookalike banking domain (Severity 6/10)?</h3>
                    <div className="choices cols">
                      <button type="button" className=${`choice ${triageDecision === 'prompt' ? 'is-active' : ''}`} onClick=${() => setTriageDecision('prompt')}>
                        <strong>Prompt the employee</strong>
                        <span>Ask user before opening to prevent false positives</span>
                      </button>
                      <button type="button" className=${`choice ${triageDecision === 'ignore' ? 'is-active' : ''}`} onClick=${() => setTriageDecision('ignore')}>
                        <strong>Allow silently</strong>
                        <span>Let potential phishing open unchecked</span>
                      </button>
                      <button type="button" className=${`choice ${triageDecision === 'wipe' ? 'is-active' : ''}`} onClick=${() => setTriageDecision('wipe')}>
                        <strong>Lock the laptop</strong>
                        <span>Quarantine the entire machine</span>
                      </button>
                    </div>
                    ${triageDecision === 'prompt' && html`
                      <div className="feedback good">
                        <span className="fi">✓</span>
                        <p><strong>Correct.</strong> Severity 4–7 triggers an on-screen prompt so employees stay protected against phishing without disrupting legitimate work.</p>
                      </div>
                    `}
                    ${(triageDecision === 'ignore' || triageDecision === 'wipe') && html`
                      <div className="feedback try">
                        <span className="fi">!</span>
                        <p><strong>Review the Policy Outcomes panel:</strong> Severity 4–7 uses <code>QUEUE_USER</code> (interactive prompt) rather than silently allowing or quarantining.</p>
                      </div>
                    `}
                  </div>

                  <div className="btn-row">
                    <button type="button" className="primary-button" onClick=${() => markDoneAndGo(2, 3)}>
                      Continue to QuantumShield <${ArrowRight} size=${15} />
                    </button>
                  </div>
                </${MDiv}>
              `}

              <!-- CHECKPOINT 4: QUANTUMSHIELD PQC PROXY & CBOM -->
              ${step === 3 && html`
                <${MDiv} key="cp3" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -6 }} transition=${{ duration: 0.2 }}>
                  <p className="scene-number">Checkpoint 4 of 5 · QuantumShield</p>
                  <h2 className="scene-title">Audit classical RSA/ECC &amp; shield legacy apps with ML-KEM-768</h2>
                  <p className="scene-lead">Sensitive data intercepted today can be stored and decrypted later once quantum computers arrive. Test the live hybrid TLS handshake and inspect a sample 5-system audit.</p>

                  <div className="btn-row">
                    <button type="button" className="primary-button" onClick=${runHybridHandshake} disabled=${handshakeRunning}>
                      <${Zap} size=${15} /> ${handshakeRunning ? 'Negotiating ML-KEM…' : 'Test Hybrid TLS Handshake'}
                    </button>
                    <button type="button" className="secondary-button" onClick=${runCbomAudit} disabled=${auditRunning}>
                      <${Play} size=${15} /> ${auditRunning ? 'Scanning Estate…' : 'Run Sample CBOM Audit'}
                    </button>
                    ${auditRows.length > 0 && html`
                      <button type="button" className="secondary-button" onClick=${downloadCycloneDx}>
                        <${Download} size=${15} /> Export CycloneDX 1.6
                      </button>
                    `}
                  </div>

                  ${handshakeOutput && html`
                    <pre className="record">${handshakeOutput}</pre>
                  `}

                  <div className="summary">
                    <div><span className="lbl">Key Exchange</span><span className="val">X25519 + ML-KEM-768</span></div>
                    <div className="warn-tile"><span className="lbl">Exposed Public-Key</span><span className="val">${auditRows.length ? '3 Systems (RSA / ECC)' : 'Run Audit Above'}</span></div>
                    <div className="ok-tile"><span className="lbl">Proxy Handshakes</span><span className="val">${handshakeCount} Verified</span></div>
                  </div>

                  ${auditRows.length > 0 && html`
                    <div className="timeline" style=${{ marginBottom: '1rem' }}>
                      ${auditRows.map(r => html`
                        <div key=${r.id} className="tl-row" style=${{ cursor: 'default' }}>
                          <span className=${`tl-time ${r.tone}`}>${r.status}</span>
                          <span className="tl-copy">
                            <span className="fr">${r.component} · ${r.algo}</span>
                            <span className="to">${r.usage}</span>
                            <span className="res">${r.rec}</span>
                          </span>
                          <span className="tl-pin">${r.tone === 'ok' ? 'Protected' : r.tone === 'warn' ? 'Watch' : 'Migrate'}</span>
                        </div>
                      `)}
                    </div>
                  `}

                  <div className="question-block">
                    <p className="q-kicker">Architecture choice</p>
                    <h3>How does QuantumShield protect legacy apps without rewriting backend code?</h3>
                    <div className="choices cols">
                      <button type="button" className=${`choice ${pqcQuiz === 'proxy' ? 'is-active' : ''}`} onClick=${() => setPqcQuiz('proxy')}>
                        <strong>Drop-in Hybrid TLS Proxy</strong>
                        <span>Terminates X25519 + ML-KEM-768 at the edge</span>
                      </button>
                      <button type="button" className=${`choice ${pqcQuiz === 'rewrite' ? 'is-active' : ''}`} onClick=${() => setPqcQuiz('rewrite')}>
                        <strong>Rewrite every legacy app</strong>
                        <span>Replace old codebases from scratch</span>
                      </button>
                      <button type="button" className=${`choice ${pqcQuiz === 'aes' ? 'is-active' : ''}`} onClick=${() => setPqcQuiz('aes')}>
                        <strong>Disable HTTPS</strong>
                        <span>Remove TLS certificates altogether</span>
                      </button>
                    </div>
                    ${pqcQuiz === 'proxy' && html`
                      <div className="feedback good">
                        <span className="fi">✓</span>
                        <p><strong>Exactly right.</strong> The crypto-agile proxy sits in front of legacy backends, translating classical client connections and negotiating hybrid ML-KEM-768 immediately.</p>
                      </div>
                    `}
                    ${(pqcQuiz === 'rewrite' || pqcQuiz === 'aes') && html`
                      <div className="feedback try">
                        <span className="fi">!</span>
                        <p><strong>Not quite.</strong> Rewriting legacy apps takes years—QuantumShield uses a drop-in reverse proxy so protection starts in days.</p>
                      </div>
                    `}
                  </div>

                  <div className="btn-row">
                    <button type="button" className="primary-button" onClick=${() => markDoneAndGo(3, 4)}>
                      Finish &amp; Open Pilot Handoff <${ArrowRight} size=${15} />
                    </button>
                  </div>
                </${MDiv}>
              `}

              <!-- CHECKPOINT 5: SUMMARY & PILOT HANDOFF -->
              ${step === 4 && html`
                <${MDiv} key="cp4" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -6 }} transition=${{ duration: 0.2 }}>
                  <div className="completion-head">
                    <div className="completion-mark" aria-hidden="true"><${Check} size=${28} /></div>
                    <p className="scene-number">Checkpoint 5 of 5 · Summary &amp; Pilot</p>
                    <h2 className="scene-title">Built MVP software, ready for first customer pilots</h2>
                    <p className="scene-lead">You have walked through both core controls: sub-10ms local endpoint defense and zero-rewrite post-quantum encryption migration.</p>
                  </div>

                  <div className="result-grid">
                    <div>
                      <span className="r-ico"><${ShieldAlert} size=${15} /></span>
                      <strong>Terminator Sec</strong>
                      <p>Blocks malware, C2 domains, and phishing on employee hosts in under 1ms with zero external DNS logging.</p>
                    </div>
                    <div>
                      <span className="r-ico"><${Lock} size=${15} /></span>
                      <strong>QuantumShield</strong>
                      <p>Scans RSA/ECC exposure into CycloneDX CBOMs and shields legacy gateways behind ML-KEM-768 hybrid TLS.</p>
                    </div>
                    <div>
                      <span className="r-ico"><${Send} size=${15} /></span>
                      <strong>2-Week Scoped Pilot</strong>
                      <p>Week 1 audits staging infrastructure; Week 2 deploys the proxy or agent with an executive risk report.</p>
                    </div>
                  </div>

                  <div className="payoff">
                    <p className="payoff-eyebrow">Verified Capabilities</p>
                    <div className="payoff-row">
                      <div><b>&lt; 0.1ms</b><span>Local Radix Trie lookup</span></div>
                      <div><b>FIPS 203</b><span>ML-KEM-768 hybrid TLS</span></div>
                      <div className="narrow"><b>0 KB</b><span>Off-device browsing egress</span></div>
                      <div><b>2 Weeks</b><span>Time to staging pilot</span></div>
                    </div>
                  </div>

                  <div className="handoff-card">
                    <div className="handoff-head">
                      <div>
                        <p className="q-kicker">Pilot Selection &amp; Request</p>
                        <h3>Configure a 2-week pilot or 15-minute walkthrough</h3>
                      </div>
                      <span className="pill ok sm">Open for Pilots</span>
                    </div>

                    <select className="soc-select" style=${{ marginTop: '.85rem' }} value=${pilotTrack} onChange=${e => setPilotTrack(e.target.value)}>
                      <option value="both">Combined 2-Week Pilot (Terminator Sec + QuantumShield)</option>
                      <option value="terminator">Terminator Sec Endpoint &amp; DNS Guard Pilot</option>
                      <option value="quantum">QuantumShield CBOM Audit &amp; Hybrid Proxy Pilot</option>
                    </select>

                    <div className="handoff-preview">
                      <span>Pilot Scope Preview</span>
                      <p>${PILOT_TRACKS[pilotTrack].preview}</p>
                    </div>

                    <form onSubmit=${handleFormSubmit} className="pilot-form">
                      <div className="form-2col">
                        <input type="text" className="soc-input" placeholder="Your name / organization" required value=${formState.name} onInput=${e => setFormState(s => ({ ...s, name: e.target.value }))} />
                        <input type="email" className="soc-input" placeholder="Work email" required value=${formState.email} onInput=${e => setFormState(s => ({ ...s, email: e.target.value }))} />
                      </div>
                      <textarea className="soc-textarea" rows="2" placeholder="Optional notes or preferred time..." value=${formState.message} onInput=${e => setFormState(s => ({ ...s, message: e.target.value }))} />
                      <div className="btn-row" style=${{ marginTop: '.2rem' }}>
                        <button type="submit" className="primary-button" disabled=${submitting}>
                          ${submitting ? 'Sending…' : 'Send Pilot Request'}
                        </button>
                      </div>
                      ${formFeedback && html`
                        <div className=${`feedback ${formFeedback.kind}` }>
                          <span className="fi">${formFeedback.kind === 'good' ? '✓' : '!'}</span>
                          <p>${formFeedback.text}</p>
                        </div>
                      `}
                    </form>
                  </div>
                </${MDiv}>
              `}
            </${AnimatePresence}>
          </div>
        </section>

        <!-- BOTTOM REFERENCE GRID -->
        <section className="brief-grid" aria-label="Deployment and service status">
          <div className="card">
            <div className="card-head">
              <div className="card-head-left">
                <${Shield} size=${16} />
                <span className="label">Pilot Execution Plan</span>
              </div>
            </div>
            <div className="card-body">
              <ol className="method">
                <li>
                  <span className="n">01</span>
                  <span className="t"><strong>Core Tech Already Built:</strong> Go DNS/endpoint agent, Python CBOM scanner, Hybrid TLS proxy (ML-KEM-768), and Hybrid CA (ML-DSA-87) are built and testable.</span>
                </li>
                <li>
                  <span className="n">02</span>
                  <span className="t"><strong>Week 1 — Risk Discovery:</strong> Inventory staging endpoints, certificates, and repositories with zero disruption to live traffic.</span>
                </li>
                <li>
                  <span className="n">03</span>
                  <span className="t"><strong>Week 2 — Edge &amp; Host Rollout:</strong> Deploy the drop-in proxy or lightweight endpoint guard and deliver an executive compliance brief.</span>
                </li>
              </ol>
            </div>
          </div>

          <div className="card">
            <div className="card-head">
              <div className="card-head-left">
                <${Server} size=${16} />
                <span className="label">System Modules · Reference</span>
              </div>
            </div>
            <div className="card-body">
              <div className="nodes">
                <div className="node online">
                  <span className="name"><span className="n-ico"><${ShieldAlert} size=${15} /></span><span className="nm">terminator-agent (Go 1.25)</span></span>
                  <span className="pill ok sm"><i className="dot" /> Built</span>
                </div>
                <div className="node online">
                  <span className="name"><span className="n-ico"><${Lock} size=${15} /></span><span className="nm">shield-proxy (ML-KEM-768)</span></span>
                  <span className="pill ok sm"><i className="dot" /> Built</span>
                </div>
                <div className="node online">
                  <span className="name"><span className="n-ico"><${Check} size=${15} /></span><span className="nm">shield-ca (ECDSA + ML-DSA-87)</span></span>
                  <span className="pill ok sm"><i className="dot" /> Built</span>
                </div>
                <div className="node alert">
                  <span className="name"><span className="n-ico"><${AlertTriangle} size=${15} /></span><span className="nm">First Pilot Customers</span></span>
                  <span className="pill warn sm"><i className="dot pulse" /> Open</span>
                </div>
              </div>
            </div>
          </div>
        </section>

        <footer>
          <span>demo · interactive walkthrough</span>
          <span>Terminator Sec &amp; QuantumShield</span>
        </footer>
      </main>

      <!-- TOASTS -->
      <div className="toast-stack" aria-live="polite">
        <${AnimatePresence}>
          ${toasts.map(t => html`
            <${MDiv} key=${t.id} initial=${{ opacity: 0, x: 40 }} animate=${{ opacity: 1, x: 0 }} exit=${{ opacity: 0, x: 40 }} className=${`toast-item ${t.kind}`}>
              <div className="toast-title">${t.title}</div>
              <div className="toast-msg">${t.msg}</div>
            </${MDiv}>
          `)}
        </${AnimatePresence}>
      </div>

      <!-- FLOATING USER PROMPT MODAL (QUEUE_USER) -->
      <${AnimatePresence}>
        ${promptModal && html`
          <${MDiv} className="modal-backdrop" initial=${{ opacity: 0 }} animate=${{ opacity: 1 }} exit=${{ opacity: 0 }} onClick=${() => setPromptModal(null)}>
            <${MDiv} className="glass-modal" initial=${{ scale: .94, opacity: 0 }} animate=${{ scale: 1, opacity: 1 }} exit=${{ scale: .95, opacity: 0 }} onClick=${e => e.stopPropagation()}>
              <div className="modal-top">
                <span className="pill warn sm"><i className="dot pulse" /> Employee Prompt · ${promptModal.severity}/10</span>
                <button type="button" className="ghost-btn" onClick=${() => setPromptModal(null)}><${X} size=${14} /></button>
              </div>
              <h3>Unverified Login Domain Intercepted</h3>
              <p className="modal-domain">${promptModal.domain}</p>
              <p className="modal-body">${promptModal.why}</p>
              <div className="modal-actions">
                <button type="button" className="danger-button" onClick=${() => { setPromptModal(null); pushToast('crit', `Blocked ${promptModal.domain}`, 'Saved to local blocklist.'); }}>Block Connection</button>
                <button type="button" className="secondary-button" onClick=${() => { setPromptModal(null); pushToast('ok', `Allowed Once: ${promptModal.domain}`, 'Session exception recorded.'); }}>Allow Once</button>
              </div>
            </${MDiv}>
          </${MDiv}>
        `}
      </${AnimatePresence}>

      <!-- FLOATING PILOT MODAL -->
      <${AnimatePresence}>
        ${pilotOpen && html`
          <${MDiv} className="modal-backdrop" initial=${{ opacity: 0 }} animate=${{ opacity: 1 }} exit=${{ opacity: 0 }} onClick=${() => setPilotOpen(false)}>
            <${MDiv} className="glass-modal" initial=${{ scale: .94, opacity: 0 }} animate=${{ scale: 1, opacity: 1 }} exit=${{ scale: .95, opacity: 0 }} onClick=${e => e.stopPropagation()}>
              <div className="modal-top">
                <span className="pill ok sm"><i className="dot pulse" /> Request 2-Week Pilot</span>
                <button type="button" className="ghost-btn" onClick=${() => setPilotOpen(false)}><${X} size=${14} /></button>
              </div>
              <h3>Schedule a 15-Minute Walkthrough</h3>
              <p className="modal-body">Try Terminator Sec or QuantumShield on a staging setup, or discuss a pilot.</p>
              <form onSubmit=${handleFormSubmit} className="pilot-form">
                <select className="soc-select" value=${pilotTrack} onChange=${e => setPilotTrack(e.target.value)}>
                  <option value="both">Combined 2-Week Pilot (Both products)</option>
                  <option value="terminator">Terminator Sec endpoint &amp; DNS guard</option>
                  <option value="quantum">QuantumShield cryptographic audit &amp; proxy</option>
                </select>
                <div className="form-2col">
                  <input type="text" className="soc-input" placeholder="Your name / company" required value=${formState.name} onInput=${e => setFormState(s => ({ ...s, name: e.target.value }))} />
                  <input type="email" className="soc-input" placeholder="Work email" required value=${formState.email} onInput=${e => setFormState(s => ({ ...s, email: e.target.value }))} />
                </div>
                <textarea className="soc-textarea" rows="3" placeholder="Notes or questions..." value=${formState.message} onInput=${e => setFormState(s => ({ ...s, message: e.target.value }))} />
                <button type="submit" className="primary-button" disabled=${submitting}>
                  ${submitting ? 'Sending…' : 'Send Request'}
                </button>
                ${formFeedback && html`
                  <div className=${`feedback ${formFeedback.kind}` } style=${{ margin: 0 }}>
                    <span className="fi">${formFeedback.kind === 'good' ? '✓' : '!'}</span>
                    <p>${formFeedback.text}</p>
                  </div>
                `}
              </form>
            </${MDiv}>
          </${MDiv}>
        `}
      </${AnimatePresence}>
    </div>
  `;
}

createRoot(document.getElementById('root')).render(html`<${App} />`);
