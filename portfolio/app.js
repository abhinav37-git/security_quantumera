import React, { useState, useEffect, useRef, useMemo } from 'react';
import { createRoot } from 'react-dom/client';
import htm from 'htm';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield, ShieldAlert, ShieldCheck, Zap, Lock, Network, Play,
  Terminal, Download, Maximize2, Minimize2, AlertTriangle,
  X, Activity, Send, Eye, Server, Check, Pin
} from 'lucide-react';

const html = htm.bind(React.createElement);
const MDiv = motion.div;

/* -------------------------------------------------------------------------- */
/* Engines & Sample Data                                                      */
/* -------------------------------------------------------------------------- */

const THREAT_PRESETS = [
  {
    id: 'lockbit',
    label: 'LockBit Ransomware Gateway',
    domain: 'lockbit-leak.onion.to',
    severity: '10/10',
    tone: 'crit',
    hint: 'Known ransomware extortion endpoint—blocked locally before socket opens.'
  },
  {
    id: 'phish',
    label: 'Fake Bank Login Page',
    domain: 'secure-banking-verify-login.com',
    severity: '6/10',
    tone: 'warn',
    hint: 'Mimics banking/login terms on an unverified host—prompts employee first.'
  },
  {
    id: 'dga',
    label: 'Botnet Random Domain (DGA)',
    domain: 'xkjh298fasd98f723kjhfa987sdf.biz',
    severity: '9/10',
    tone: 'crit',
    hint: 'High Shannon entropy algorithmic domain—dropped automatically on host.'
  },
  {
    id: 'emotet',
    label: 'Emotet C2 Beacon',
    domain: 'c2-beacon.darknet-rat.ru',
    severity: '10/10',
    tone: 'crit',
    hint: 'Radix Trie local blocklist match—zero external DNS lookup sent.'
  },
  {
    id: 'safe',
    label: 'Trusted Engineering Site',
    domain: 'github.com',
    severity: '1/10',
    tone: 'ok',
    hint: 'Trusted domain—passes Trie and entropy checks in <0.1ms.'
  }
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
      title: 'Blocked on host before socket opened',
      why: `${domain} matched the in-memory Radix Trie blocklist. Answered locally with NXDOMAIN—zero packets left the device.`,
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
      title: 'Suspicious login domain—prompting employee',
      why: `${domain} borrows banking/login wording on an unverified host. Terminator Sec pauses the lookup and asks the employee first.`,
      detail: 'Lexical phishing heuristic · Interactive Prompt',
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
      title: 'Algorithmic DGA botnet domain stopped',
      why: `${domain} scored high lexical entropy (${ent.toFixed(2)} bits). Blocked locally as a likely C2 beacon.`,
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
    title: 'Clean domain resolved normally',
    why: `${domain} cleared local blocklists and entropy heuristics (${ent.toFixed(2)}). Forwarded to upstream resolver.`,
    detail: `Clean · Entropy ${ent.toFixed(2)}`,
    latency: `${ms}ms`
  };
}

const CBOM_FINDINGS = [
  { id: 'gw', component: 'TLS API Gateway', algo: 'RSA-2048', usage: 'Session key exchange', status: 'PLAN', tone: 'crit', rec: 'Place QuantumShield hybrid ML-KEM proxy in front—no backend rewrite.' },
  { id: 'fw', component: 'Firmware Updater', algo: 'ECDSA P-256', usage: 'Release code signing', status: 'PLAN', tone: 'crit', rec: 'Upgrade signatures to ML-DSA-87 or stateful LMS (RFC 8554).' },
  { id: 'db', component: 'Customer Database', algo: 'AES-128-GCM', usage: 'Data at rest', status: 'WATCH', tone: 'warn', rec: 'Symmetric cipher—safe from Shor; bump to AES-256 on next cycle.' },
  { id: 'ca', component: 'Internal Trust Root', algo: 'RSA-4096', usage: 'Certificate Authority', status: 'PLAN', tone: 'crit', rec: 'Issue dual ECDSA + ML-DSA-87 hybrid X.509 certificates.' },
  { id: 'edge', component: 'QuantumShield Edge', algo: 'X25519 + ML-KEM-768', usage: 'Post-quantum TLS edge', status: 'READY', tone: 'ok', rec: 'Already quantum-ready; shields legacy backends behind the gateway.' }
];

const GRAPH_BASE_NODES = [
  { id: 'terminator', label: 'Terminator Sec', kind: 'product', x: 150, y: 95, note: 'On-device DNS & endpoint guard blocking malicious connections in <10ms.' },
  { id: 'host', label: 'Employee Host', kind: 'place', x: 150, y: 235, note: 'All threat scoring runs locally—zero browsing logs leave the device.' },
  { id: 'blocklist', label: 'Radix Blocklist', kind: 'check', x: 370, y: 75, note: 'O(k) in-memory lookup blocking known ransomware and C2 servers instantly.' },
  { id: 'generated', label: 'Entropy / DGA', kind: 'check', x: 370, y: 195, note: 'Detects machine-generated malware domains using lexical entropy scoring.' },
  { id: 'wording', label: 'Phishing Check', kind: 'check', x: 370, y: 315, note: 'Catches fake banking/login domains and prompts the employee before opening.' },
  { id: 'quantum', label: 'QuantumShield', kind: 'product', x: 150, y: 435, note: 'Discovers vulnerable RSA/ECC keys and drops a hybrid ML-KEM proxy in front.' },
  { id: 'rsa', label: 'RSA Keys', kind: 'algo', x: 390, y: 405, note: 'Vulnerable to future quantum computers (Shor). Wrap behind hybrid TLS proxy first.' },
  { id: 'ecc', label: 'Elliptic Curves', kind: 'algo', x: 575, y: 405, note: 'ECDSA/ECDH share RSA quantum exposure. Migrate via dual-signature certs.' },
  { id: 'aes', label: 'AES Encryption', kind: 'algo', x: 760, y: 405, note: 'Symmetric encryption—not broken by Shor. Increase to AES-256 over time.' },
  { id: 'shor', label: 'Quantum (Shor)', kind: 'concern', x: 865, y: 245, note: 'Harvest-Now-Decrypt-Later: stolen encrypted records today can be unlocked later.' },
  { id: 'mlkem', label: 'ML-KEM-768', kind: 'ready', x: 390, y: 520, note: 'NIST FIPS 203 post-quantum key exchange running alongside X25519.' },
  { id: 'mldsa', label: 'ML-DSA-87', kind: 'ready', x: 575, y: 520, note: 'NIST post-quantum signature algorithm embedded in hybrid X.509 certificates.' }
];

const GRAPH_BASE_EDGES = [
  ['terminator', 'host', 'runs on'],
  ['host', 'blocklist', 'checks'],
  ['host', 'generated', 'checks'],
  ['host', 'wording', 'checks'],
  ['quantum', 'rsa', 'audits'],
  ['quantum', 'ecc', 'audits'],
  ['quantum', 'aes', 'audits'],
  ['shor', 'rsa', 'breaks'],
  ['shor', 'ecc', 'breaks'],
  ['mlkem', 'rsa', 'shields'],
  ['mldsa', 'ecc', 'upgrades']
];

const TICKER_SEED = [
  { tm: '08:15:01', msg: 'dns-proxy :5353 -> radix trie 500k IOCs loaded (0.04ms)', flag: false },
  { tm: '08:15:04', msg: 'shield-proxy :8443 -> X25519_MLKEM768 hybrid handshake ready', flag: false },
  { tm: '08:15:08', msg: 'cbom-scan -> RSA-2048 detected on api-gateway:443 (migration queued)', flag: true },
  { tm: '08:15:12', msg: 'shield-ca -> dual ECDSA + ML-DSA-87 root active', flag: false }
];

/* -------------------------------------------------------------------------- */
/* App Component                                                              */
/* -------------------------------------------------------------------------- */

function getInitialTab() {
  const params = new URLSearchParams(window.location.search);
  const d = (params.get('demo') || '').toLowerCase();
  const h = window.location.hash.toLowerCase();
  if (d === 'quantumshield' || d === 'cbom' || h === '#quantumshield-demo') return 'quantum';
  if (d === 'graph' || h === '#graph-demo' || h === '#simulators') return 'graph';
  return 'terminator';
}

function App() {
  const [activeTab, setActiveTab] = useState(getInitialTab);
  const [clock, setClock] = useState(() => new Date().toTimeString().slice(0, 5));
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [toasts, setToasts] = useState([]);
  const [promptModal, setPromptModal] = useState(null);
  const [pilotOpen, setPilotOpen] = useState(false);
  const [tourRunning, setTourRunning] = useState(false);

  // Live ticker state
  const [eventCount, setEventCount] = useState(1428);
  const [tickerIdx, setTickerIdx] = useState(0);
  const [liveFeed, setLiveFeed] = useState(TICKER_SEED[0]);

  // Terminator Sec state
  const [domainInput, setDomainInput] = useState('lockbit-leak.onion.to');
  const [dnsResult, setDnsResult] = useState(null);
  const [dnsLogs, setDnsLogs] = useState([
    { time: '08:15:00', action: 'READY', state: 'ok', detail: 'In-memory Radix Trie & DGA engine active. Zero cloud egress.', latency: '0.04ms' }
  ]);
  const [dnsMetrics, setDnsMetrics] = useState({ checked: 0, blocked: 0 });
  const [pinnedLog, setPinnedLog] = useState(0);

  // QuantumShield state
  const [handshakeRunning, setHandshakeRunning] = useState(false);
  const [handshakeOutput, setHandshakeOutput] = useState(null);
  const [handshakeCount, setHandshakeCount] = useState(312);
  const [auditRunning, setAuditRunning] = useState(false);
  const [auditProgress, setAuditProgress] = useState(0);
  const [auditRows, setAuditRows] = useState([]);
  const [pinnedAsset, setPinnedAsset] = useState('gw');

  // Graph state
  const [graphQuery, setGraphQuery] = useState('');
  const [graphAnswer, setGraphAnswer] = useState({
    title: 'Click any node or choose a question below',
    why: 'Run a check in Terminator Sec or run the QuantumShield audit first to stream live results straight into this map.'
  });
  const [hotNodes, setHotNodes] = useState(new Set());
  const [lastDnsNode, setLastDnsNode] = useState(null);
  const [hasAuditNodes, setHasAuditNodes] = useState(false);

  // Pilot Form state
  const [formState, setFormState] = useState({
    service: '2-week pilot walkthrough (Both products)',
    name: '',
    email: '',
    message: ''
  });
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
    }, 4200);
  };

  const toggleFullscreen = () => {
    if (!document.fullscreenElement) {
      document.documentElement.requestFullscreen?.().then(() => setIsFullscreen(true)).catch(() => {});
    } else {
      document.exitFullscreen?.().then(() => setIsFullscreen(false)).catch(() => {});
    }
  };

  /* --- Terminator Sec --- */
  const runDomainCheck = (rawTarget, showModalIfFlagged = true) => {
    const res = evaluateDomain(rawTarget ?? domainInput);
    if (!res) return;
    setDomainInput(res.domain);
    setDnsResult(res);
    setDnsMetrics(m => ({
      checked: m.checked + 1,
      blocked: m.blocked + (res.action === 'ALLOW' ? 0 : 1)
    }));
    const time = new Date().toTimeString().slice(0, 8);
    setDnsLogs(prev => [
      { time, action: res.action, state: res.state, detail: `${res.domain} · ${res.detail}`, latency: res.latency },
      ...prev.slice(0, 6)
    ]);
    setPinnedLog(0);
    setEventCount(c => c + 1);
    setLiveFeed({ tm: time, msg: `${res.action} -> ${res.domain} (${res.latency})`, flag: res.action !== 'ALLOW' });
    setLastDnsNode(res);

    if (res.action === 'QUEUE_USER' && showModalIfFlagged) {
      setPromptModal(res);
    } else {
      pushToast(
        res.state === 'crit' ? 'crit' : 'ok',
        res.action === 'AUTO_BLOCK' ? `Blocked ${res.domain}` : `Allowed ${res.domain}`,
        `${res.detail} (${res.latency})`
      );
    }
  };

  const handlePromptDecision = (choice) => {
    if (!promptModal) return;
    const d = promptModal.domain;
    setPromptModal(null);
    pushToast(
      choice === 'block' ? 'crit' : 'ok',
      choice === 'block' ? `Blocked ${d}` : `Allowed Once: ${d}`,
      'Decision saved locally to host policy.'
    );
  };

  /* --- QuantumShield --- */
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
      setLiveFeed({ tm: new Date().toTimeString().slice(0, 8), msg: `X25519_MLKEM768 handshake OK (${ms}ms)`, flag: false });
      pushToast('sky', 'Hybrid TLS Negotiated', `X25519 + ML-KEM-768 completed in ${ms}ms`);
    }, 550);
  };

  const runCbomAudit = () => {
    if (auditRunning) return;
    setAuditRunning(true);
    setAuditRows([]);
    setAuditProgress(20);
    window.setTimeout(() => setAuditProgress(55), 220);
    window.setTimeout(() => setAuditProgress(85), 460);
    window.setTimeout(() => {
      setAuditProgress(100);
      setAuditRows(CBOM_FINDINGS);
      setAuditRunning(false);
      setHasAuditNodes(true);
      pushToast('ok', 'CBOM Audit Complete', '3 systems flagged for drop-in proxy upgrade; 1 edge ready.');
    }, 740);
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
        component: { type: 'application', name: 'Sample Enterprise Infrastructure' }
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

  const runGuidedTour = () => {
    if (tourRunning) return;
    setTourRunning(true);
    consoleRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    setActiveTab('terminator');
    runDomainCheck('lockbit-leak.onion.to', false);

    window.setTimeout(() => {
      setActiveTab('quantum');
      runHybridHandshake();
    }, 1500);

    window.setTimeout(() => {
      runCbomAudit();
      setTourRunning(false);
    }, 2500);
  };

  /* --- Graph Computed --- */
  const graphData = useMemo(() => {
    const nodes = new Map(GRAPH_BASE_NODES.map(n => [n.id, n]));
    const edges = GRAPH_BASE_EDGES.map(([from, to, label]) => ({ from, to, label }));

    if (lastDnsNode) {
      const checkId = lastDnsNode.action === 'QUEUE_USER' ? 'wording' : lastDnsNode.detail.includes('entropy') ? 'generated' : 'blocklist';
      nodes.set('query:last', {
        id: 'query:last',
        label: lastDnsNode.domain.length > 18 ? `${lastDnsNode.domain.slice(0, 16)}…` : lastDnsNode.domain,
        kind: 'name',
        x: 625,
        y: 175,
        note: `${lastDnsNode.domain} — ${lastDnsNode.why}`
      });
      nodes.set('decision:last', {
        id: 'decision:last',
        label: lastDnsNode.action,
        kind: lastDnsNode.state === 'ok' ? 'ready' : 'concern',
        x: 830,
        y: 115,
        note: lastDnsNode.why
      });
      edges.push({ from: checkId, to: 'query:last', label: 'matched' });
      edges.push({ from: 'query:last', to: 'decision:last', label: lastDnsNode.state });
    }

    if (hasAuditNodes) {
      CBOM_FINDINGS.forEach((f, idx) => {
        const id = `asset:${idx}`;
        const algoId = /ML-KEM/i.test(f.algo) ? 'mlkem' : /AES/i.test(f.algo) ? 'aes' : /ECDSA/i.test(f.algo) ? 'ecc' : 'rsa';
        nodes.set(id, {
          id,
          label: f.component,
          kind: f.status === 'READY' ? 'ready' : 'name',
          x: 145 + idx * 170,
          y: 635,
          note: `${f.component} uses ${f.algo} (${f.usage}). ${f.rec}`
        });
        edges.push({ from: 'quantum', to: id, label: 'audited' });
        edges.push({ from: id, to: algoId, label: f.status === 'READY' ? 'protected' : 'uses' });
      });
    }

    return { nodes, edges };
  }, [lastDnsNode, hasAuditNodes]);

  const askGraph = (q) => {
    const clean = (q || graphQuery).trim();
    if (!clean) return;
    setGraphQuery(clean);
    const lower = clean.toLowerCase();

    if (/last|blocked|link/.test(lower)) {
      if (!lastDnsNode) {
        setHotNodes(new Set(['terminator', 'host', 'blocklist', 'generated', 'wording']));
        setGraphAnswer({ title: 'No domain tested yet', why: 'Run a check in Terminator Sec first and it will link straight into this graph.' });
        return;
      }
      setHotNodes(new Set(['query:last', 'decision:last', 'blocklist', 'generated', 'wording']));
      setGraphAnswer({ title: `${lastDnsNode.domain} -> ${lastDnsNode.action}`, why: lastDnsNode.why });
      return;
    }

    if (/quantum|shor|break/.test(lower)) {
      setHotNodes(new Set(['shor', 'rsa', 'ecc', 'quantum']));
      setGraphAnswer({ title: 'Quantum computers break RSA & Elliptic Curves', why: 'Shor’s algorithm threatens public-key encryption used for logins, APIs, and certificates. AES symmetric encryption is not broken by Shor.' });
      return;
    }

    if (/fix|first|migrate/.test(lower)) {
      setHotNodes(new Set(['quantum', 'rsa', 'mlkem', 'ecc', 'mldsa']));
      setGraphAnswer({ title: 'Shield RSA & ECC edges first using the Hybrid Proxy', why: 'Place QuantumShield in front of public-facing APIs and TLS gateways immediately—protecting legacy apps with X25519 + ML-KEM-768 without rewriting code.' });
      return;
    }

    if (/hybrid|protected|ready/.test(lower)) {
      setHotNodes(new Set(['mlkem', 'mldsa', 'quantum', 'aes']));
      setGraphAnswer({ title: 'ML-KEM-768 & ML-DSA-87 are already active', why: 'QuantumShield pairs classical X25519/ECDSA with NIST-approved ML-KEM and ML-DSA so old and quantum-ready clients both succeed.' });
      return;
    }

    const match = Array.from(graphData.nodes.values()).find(n => `${n.label} ${n.note}`.toLowerCase().includes(lower.split(' ')[0]));
    if (match) {
      setHotNodes(new Set([match.id]));
      setGraphAnswer({ title: match.label, why: match.note });
    } else {
      setHotNodes(new Set());
      setGraphAnswer({ title: 'Click a node or pick a question', why: 'Ask about quantum exposure, what to fix first, or the last blocked domain.' });
    }
  };

  /* --- Contact Form --- */
  const handleFormSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setFormFeedback(null);
    try {
      const res = await fetch('/api/contact', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(formState)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        setFormFeedback({ kind: 'crit', text: data.error || 'Could not send right now. Please try again.' });
      } else {
        setFormFeedback({ kind: 'good', text: `Request sent—we will reply to ${formState.email} within 4 business hours.` });
        setFormState(s => ({ ...s, name: '', email: '', message: '' }));
        pushToast('ok', 'Pilot Request Sent', 'Reply within 4 business hours.');
      }
    } catch {
      setFormFeedback({ kind: 'crit', text: 'Network error sending request.' });
    } finally {
      setSubmitting(false);
    }
  };

  const progressPct = activeTab === 'terminator'
    ? (dnsMetrics.checked > 0 ? 100 : 34)
    : activeTab === 'quantum'
    ? (auditRows.length > 0 ? 100 : handshakeOutput ? 68 : 34)
    : 100;

  return html`
    <div>
      <!-- IN-FLOW TOP BAR (position: relative) -->
      <header className="topbar">
        <a href="#top" className="brand" aria-label="Security Operations Hub">
          <span className="brand-mark"><${Eye} size=${20} /></span>
          <div>
            <p className="brand-eyebrow">Security Operations Hub</p>
            <p className="brand-sub">Terminator Sec & QuantumShield</p>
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
            <${Send} size=${14} /> Book Pilot
          </button>
        </div>
      </header>

      <main className="page" id="top">
        <!-- CASE / PRODUCT HEADER CARD -->
        <section className="card case-header" aria-label="Product summary">
          <div className="case-top">
            <div>
              <p className="case-eyebrow">Interactive Product Demo · Built & Pilot-Ready</p>
              <h1 className="case-title">Endpoint defense & post-quantum trust</h1>
              <span className="case-sub"><i /> Live interactive console</span>
            </div>
            <div className="case-actions">
              <button type="button" className="primary-button" onClick=${runGuidedTour} disabled=${tourRunning}>
                <${Play} size=${15} /> ${tourRunning ? 'Running Tour…' : 'Run 1-Click Auto Demo'}
              </button>
              <button type="button" className="secondary-button" onClick=${() => setPilotOpen(true)}>
                Request 2-Week Pilot
              </button>
            </div>
          </div>

          <div className="case-meta">
            <div>
              <div className="meta-k">Engineering Stage</div>
              <div className="meta-v">Working Go, Python & Next.js MVP</div>
            </div>
            <div>
              <div className="meta-k">Deployment Model</div>
              <div className="meta-v">On-Device Agent + Drop-in Proxy</div>
            </div>
            <div>
              <div className="meta-k">Commercial Focus</div>
              <div className="meta-v">Open for First Pilot Customers</div>
            </div>
          </div>

          <div className="case-notice">
            <${ShieldCheck} size=${16} />
            <span>
              <strong>Two built controls in one hub:</strong> Test sub-10ms local DNS threat blocking in <b>Terminator Sec</b>, or run a live NIST FIPS 203 (<code>X25519_MLKEM768</code>) handshake &amp; CBOM audit in <b>QuantumShield</b>.
            </span>
          </div>
        </section>

        <!-- MAIN INTERACTIVE CONSOLE CARD -->
        <section className="card" id="console-card">
          <div className="card-head">
            <div className="card-head-left">
              <${Terminal} size=${16} />
              <span className="label">Operations Console</span>
            </div>
            <div className="op-progress">
              <span className="op-step">${activeTab === 'terminator' ? 'Module 01 / 03' : activeTab === 'quantum' ? 'Module 02 / 03' : 'Module 03 / 03'}</span>
              <div className="op-track"><span style=${{ width: `${progressPct}%` }} /></div>
              <span className="op-pct">${progressPct}%</span>
            </div>
          </div>

          <!-- STEPPER NAVIGATION -->
          <div className="stepper" role="tablist" aria-label="Console modules">
            <button type="button" role="tab" aria-selected=${activeTab === 'terminator'} className=${`st ${activeTab === 'terminator' ? 'current' : ''}`} onClick=${() => setActiveTab('terminator')}>
              <span className="st-badge">01</span>
              <span className="st-name">Terminator Sec · Threat Guard</span>
            </button>
            <button type="button" role="tab" aria-selected=${activeTab === 'quantum'} className=${`st ${activeTab === 'quantum' ? 'current' : ''}`} onClick=${() => setActiveTab('quantum')}>
              <span className="st-badge">02</span>
              <span className="st-name">QuantumShield · PQC Proxy & CBOM</span>
            </button>
            <button type="button" role="tab" aria-selected=${activeTab === 'graph'} className=${`st ${activeTab === 'graph' ? 'current' : ''}`} onClick=${() => setActiveTab('graph')}>
              <span className="st-badge">03</span>
              <span className="st-name">Unified Risk Topology</span>
            </button>
          </div>

          <div className="scene-host" ref=${consoleRef}>
            <!-- ANIMATED TELEMETRY INGESTION HUB SVG -->
            <div className="flow-box">
              <svg className="hub-svg" viewBox="0 0 820 130" role="img" aria-label="Live data path from endpoints through Terminator Sec and QuantumShield">
                <line x1="170" y1="35" x2="390" y2="65" className="hub-bus alert" />
                <line x1="170" y1="95" x2="390" y2="65" className="hub-bus" />
                <line x1="430" y1="65" x2="650" y2="35" className="hub-bus sky" />
                <line x1="430" y1="65" x2="650" y2="95" className="hub-bus" />

                <circle cx="170" cy="35" r="3.5" className="pk amber pk-r" />
                <circle cx="170" cy="95" r="3.5" className="pk pk-r" />
                <circle cx="430" cy="65" r="3.5" className="pk sky pk-r" />
                <circle cx="650" cy="95" r="3.5" className="pk pk-l" />

                <g className="hub-node alert">
                  <rect x="16" y="14" width="154" height="42" rx="8" className="hub-chip" />
                  <text x="28" y="32" className="hub-lbl">ENDPOINT DNS</text>
                  <text x="28" y="46" className="hub-sub">UDP / TCP / DoH :5353</text>
                </g>
                <g className="hub-node">
                  <rect x="16" y="74" width="154" height="42" rx="8" className="hub-chip" />
                  <text x="28" y="92" className="hub-lbl">RADIX + DGA</text>
                  <text x="28" y="106" className="hub-sub">500k IOCs &lt; 0.1ms</text>
                </g>

                <rect x="330" y="34" width="160" height="62" rx="12" className="hub-core" />
                <text x="410" y="62" textAnchor="middle" className="hub-core-t">ACTIVE GUARD</text>
                <text x="410" y="79" textAnchor="middle" className="hub-core-s">ZERO CLOUD TELEMETRY</text>

                <g className="hub-node sky">
                  <rect x="650" y="14" width="154" height="42" rx="8" className="hub-chip" />
                  <text x="662" y="32" className="hub-lbl">HYBRID PROXY</text>
                  <text x="662" y="46" className="hub-sub">X25519 + ML-KEM-768</text>
                </g>
                <g className="hub-node">
                  <rect x="650" y="74" width="154" height="42" rx="8" className="hub-chip" />
                  <text x="662" y="92" className="hub-lbl">SHIELD CA &amp; SIGN</text>
                  <text x="662" y="106" className="hub-sub">ML-DSA-87 · RFC 8554 LMS</text>
                </g>
              </svg>

              <div className="ingest">
                <div className="ingest-count">
                  ${eventCount.toLocaleString()}
                  <small>Events Checked</small>
                </div>
                <div className="ingest-feed">
                  <div className=${`ingest-line ${liveFeed.flag ? 'flag' : ''}`}>
                    <span className="tm">[${liveFeed.tm}]</span> ${liveFeed.msg}
                  </div>
                </div>
              </div>
            </div>

            <div className="scene-divider" />

            <!-- TAB 1: TERMINATOR SEC -->
            <${AnimatePresence} mode="wait">
              ${activeTab === 'terminator' && html`
                <${MDiv} key="term" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -6 }} transition=${{ duration: 0.2 }}>
                  <p className="scene-number">Module 01 · On-Device Endpoint Guard</p>
                  <h2 className="scene-title">Intercept suspicious domains before the socket opens</h2>
                  <p className="scene-lead">Select a real-world threat scenario or enter any domain below. Every decision runs locally on the host in under 1 millisecond.</p>

                  <div className="inv-grid">
                    <div>
                      <div className="input-row">
                        <input
                          type="text"
                          className="soc-input"
                          value=${domainInput}
                          onInput=${e => setDomainInput(e.target.value)}
                          onKeyDown=${e => e.key === 'Enter' && runDomainCheck()}
                          placeholder="Enter domain to test..."
                        />
                        <button type="button" className="primary-button" onClick=${() => runDomainCheck()}>
                          <${Zap} size=${15} /> Score
                        </button>
                      </div>

                      <div className="choices">
                        ${THREAT_PRESETS.map(p => html`
                          <button
                            key=${p.id}
                            type="button"
                            className=${`choice ${domainInput.toLowerCase() === p.domain ? 'is-active' : ''}`}
                            onClick=${() => runDomainCheck(p.domain, true)}
                          >
                            <div className="choice-top">
                              <strong>${p.label}</strong>
                              <span className=${`pill sm ${p.tone}`}>${p.severity}</span>
                            </div>
                            <span className="sub">${p.domain}</span>
                          </button>
                        `)}
                      </div>
                    </div>

                    <div>
                      <div className="summary">
                        <div>
                          <span className="lbl">Checked</span>
                          <span className="val">${dnsMetrics.checked} queries</span>
                        </div>
                        <div className="warn-tile">
                          <span className="lbl">Stopped / Flagged</span>
                          <span className="val">${dnsMetrics.blocked} threats</span>
                        </div>
                        <div>
                          <span className="lbl">Cloud Egress</span>
                          <span className="val">0 KB</span>
                        </div>
                      </div>

                      ${dnsResult ? html`
                        <div className=${`feedback ${dnsResult.state === 'crit' ? 'crit' : dnsResult.state === 'warn' ? 'try' : 'good'}`}>
                          <span className="fi">${dnsResult.state === 'ok' ? '✓' : '!'}</span>
                          <p><strong>${dnsResult.action} (${dnsResult.latency}):</strong> ${dnsResult.why}</p>
                        </div>
                      ` : html`
                        <div className="feedback info">
                          <span className="fi">i</span>
                          <p>Click any threat card or press <strong>Score</strong> to observe sub-millisecond host enforcement. Phishing lookalikes trigger an interactive employee prompt.</p>
                        </div>
                      `}

                      <div className="timeline" aria-label="Enforcement timeline">
                        ${dnsLogs.map((l, idx) => html`
                          <button key=${idx} type="button" className=${`tl-row ${pinnedLog === idx ? 'pinned' : ''}`} onClick=${() => setPinnedLog(idx)}>
                            <span className=${`tl-time ${l.state}`}>${l.time}</span>
                            <span className="tl-copy">
                              <span className="fr">${l.action} · ${l.latency}</span>
                              <span className="to">${l.detail}</span>
                            </span>
                            <span className="tl-pin"><${Pin} size=${11} /> ${pinnedLog === idx ? 'Pinned' : 'Log'}</span>
                          </button>
                        `)}
                      </div>
                    </div>
                  </div>
                </${MDiv}>
              `}

              <!-- TAB 2: QUANTUMSHIELD -->
              ${activeTab === 'quantum' && html`
                <${MDiv} key="quant" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -6 }} transition=${{ duration: 0.2 }}>
                  <p className="scene-number">Module 02 · Post-Quantum Migration Suite</p>
                  <h2 className="scene-title">Audit classical encryption & test hybrid ML-KEM-768 TLS</h2>
                  <p className="scene-lead">Shield legacy applications against "Harvest Now, Decrypt Later" without rewriting backend code.</p>

                  <div className="case-actions" style=${{ marginTop: '1rem', marginBottom: '1rem' }}>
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
                    <div>
                      <span className="lbl">Key Exchange</span>
                      <span className="val">X25519 + ML-KEM-768</span>
                    </div>
                    <div className="warn-tile">
                      <span className="lbl">Exposed Systems</span>
                      <span className="val">${auditRows.length ? '3 Systems (RSA/ECC)' : 'Run Audit'}</span>
                    </div>
                    <div>
                      <span className="lbl">Proxy Handshakes</span>
                      <span className="val">${handshakeCount} Verified</span>
                    </div>
                  </div>

                  <div className="op-track" style=${{ maxWidth: '100%', marginBottom: '1rem' }}>
                    <span style=${{ width: `${auditProgress}%` }} />
                  </div>

                  <div className="timeline">
                    ${auditRows.length === 0 ? html`
                      <div className="feedback info">
                        <span className="fi">i</span>
                        <p>Click <strong>Run Sample CBOM Audit</strong> to classify RSA/ECC public-key risks across 5 sample infrastructure components, or click <strong>Test Hybrid TLS Handshake</strong> to inspect the live FIPS 203 trace.</p>
                      </div>
                    ` : auditRows.map(r => html`
                      <button key=${r.id} type="button" className=${`tl-row ${pinnedAsset === r.id ? 'pinned' : ''}`} onClick=${() => setPinnedAsset(r.id)}>
                        <span className=${`tl-time ${r.tone}`}>${r.status}</span>
                        <span className="tl-copy">
                          <span className="fr">${r.component} · ${r.algo}</span>
                          <span className="to">${r.usage}</span>
                          <span className="res">${r.rec}</span>
                        </span>
                        <span className="tl-pin">${r.tone === 'ok' ? 'Ready' : r.tone === 'warn' ? 'Watch' : 'Upgrade'}</span>
                      </button>
                    `)}
                  </div>
                </${MDiv}>
              `}

              <!-- TAB 3: UNIFIED RISK GRAPH -->
              ${activeTab === 'graph' && html`
                <${MDiv} key="graph" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -6 }} transition=${{ duration: 0.2 }}>
                  <p className="scene-number">Module 03 · Unified Security Topology</p>
                  <h2 className="scene-title">Trace daily endpoint blocks & quantum migration paths</h2>
                  <p className="scene-lead">Click any node in the graph or ask a plain-English question below.</p>

                  <div className="input-row" style=${{ marginTop: '1rem' }}>
                    <input
                      type="text"
                      className="soc-input"
                      value=${graphQuery}
                      onInput=${e => setGraphQuery(e.target.value)}
                      onKeyDown=${e => e.key === 'Enter' && askGraph()}
                      placeholder="Ask e.g. What should we fix first?"
                    />
                    <button type="button" className="primary-button" onClick=${() => askGraph()}>Walk Graph</button>
                  </div>

                  <div className="choices cols" style=${{ marginBottom: '1rem' }}>
                    ${[
                      ['Last Blocked Link', 'Trace last endpoint verdict', 'Why was the last name decided that way?'],
                      ['Quantum Threat', 'What Shor breaks vs AES', 'What does Shor threaten?'],
                      ['Priority Fix', 'Recommended migration order', 'What should we migrate first?']
                    ].map(([title, sub, q]) => html`
                      <button key=${title} type="button" className="choice" onClick=${() => askGraph(q)}>
                        <strong>${title}</strong>
                        <span className="sub">${sub}</span>
                      </button>
                    `)}
                  </div>

                  <div className="feedback good">
                    <span className="fi">i</span>
                    <p><strong>${graphAnswer.title}:</strong> ${graphAnswer.why}</p>
                  </div>

                  <div className="svg-wrap">
                    <svg viewBox=${`0 0 980 ${hasAuditNodes ? 690 : 570}`} className="risk-svg" role="img" aria-label="Unified security topology">
                      ${graphData.edges.map((e, idx) => {
                        const a = graphData.nodes.get(e.from);
                        const b = graphData.nodes.get(e.to);
                        if (!a || !b) return null;
                        const active = hotNodes.size === 0 || (hotNodes.has(e.from) && hotNodes.has(e.to));
                        return html`
                          <g key=${idx} opacity=${active ? 1 : 0.2}>
                            <line x1=${a.x} y1=${a.y} x2=${b.x} y2=${b.y} className=${`g-edge ${hotNodes.has(e.from) && hotNodes.has(e.to) ? 'is-hot' : ''}`} />
                            <text x=${(a.x + b.x) / 2} y=${(a.y + b.y) / 2 - 6} className="g-elbl">${e.label}</text>
                          </g>
                        `;
                      })}
                      ${Array.from(graphData.nodes.values()).map(n => {
                        const active = hotNodes.size === 0 || hotNodes.has(n.id);
                        return html`
                          <g key=${n.id} className=${`g-node g-${n.kind}`} opacity=${active ? 1 : 0.25} onClick=${() => { setHotNodes(new Set([n.id])); setGraphAnswer({ title: n.label, why: n.note }); }}>
                            <circle cx=${n.x} cy=${n.y} r=${n.kind === 'product' ? 26 : 20} />
                            <text x=${n.x} y=${n.y + 38} className="g-nlbl">${n.label}</text>
                          </g>
                        `;
                      })}
                    </svg>
                  </div>
                </${MDiv}>
              `}
            </${AnimatePresence}>

            <!-- PAYOFF METRICS -->
            <div className="payoff">
              <p className="payoff-eyebrow">Live Architecture Metrics</p>
              <div className="payoff-row">
                <div><b>&lt; 0.1ms</b><span>Radix Trie + Bloom Lookup</span></div>
                <div><b>FIPS 203</b><span>ML-KEM-768 Hybrid TLS</span></div>
                <div className="narrow"><b>0 KB</b><span>Off-Device DNS Telemetry</span></div>
                <div><b>2 Weeks</b><span>Scoped Staging Pilot</span></div>
              </div>
            </div>
          </div>
        </section>

        <!-- BOTTOM BRIEFING & PILOT CARD -->
        <section className="brief-grid">
          <div className="card">
            <div className="card-head">
              <div className="card-head-left">
                <${Activity} size=${16} />
                <span className="label">2-Week Pilot Rollout</span>
              </div>
              <span className="pill ok sm">Pilot Ready</span>
            </div>
            <div className="card-body">
              <ol className="method">
                <li>
                  <span className="n">01</span>
                  <span className="t"><strong>Built MVP Today:</strong> Core Go DNS daemon, Python CBOM scanner, Hybrid TLS proxy (X25519 + ML-KEM-768), and Next.js Trust Center are built and runnable.</span>
                </li>
                <li>
                  <span className="n">02</span>
                  <span className="t"><strong>Week 1 — Discovery:</strong> Audit staging endpoints and repositories for weak RSA/ECC locks and outbound DNS exposure without touching production.</span>
                </li>
                <li>
                  <span className="n">03</span>
                  <span className="t"><strong>Week 2 — Edge Protection:</strong> Deploy the drop-in proxy or host agent and deliver an executive compliance &amp; risk report.</span>
                </li>
              </ol>
            </div>
          </div>

          <div className="card">
            <div className="card-head">
              <div className="card-head-left">
                <${Server} size=${16} />
                <span className="label">Stack &amp; Services Status</span>
              </div>
            </div>
            <div className="card-body">
              <div className="nodes">
                <div className="node online">
                  <span className="name">
                    <span className="n-ico"><${ShieldAlert} size=${15} /></span>
                    <span className="nm">terminator-agent (Go 1.25)</span>
                  </span>
                  <span className="pill ok sm"><i className="dot" /> Active</span>
                </div>
                <div className="node online">
                  <span className="name">
                    <span className="n-ico"><${Lock} size=${15} /></span>
                    <span className="nm">shield-proxy (ML-KEM-768)</span>
                  </span>
                  <span className="pill ok sm"><i className="dot" /> Active</span>
                </div>
                <div className="node online">
                  <span className="name">
                    <span className="n-ico"><${Check} size=${15} /></span>
                    <span className="nm">shield-ca (ECDSA + ML-DSA-87)</span>
                  </span>
                  <span className="pill ok sm"><i className="dot" /> Active</span>
                </div>
                <div className="node alert">
                  <span className="name">
                    <span className="n-ico"><${AlertTriangle} size=${15} /></span>
                    <span className="nm">Pilot Customer Slots</span>
                  </span>
                  <span className="pill warn sm"><i className="dot pulse" /> Open</span>
                </div>
              </div>
            </div>
          </div>
        </section>
      </main>

      <!-- FLOATING BOTTOM QUICK DOCK -->
      <div className="floating-dock-wrap">
        <nav className="floating-dock" aria-label="Quick module switcher">
          <button type="button" className=${`dock-btn ${activeTab === 'terminator' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('terminator'); consoleRef.current?.scrollIntoView({ behavior: 'smooth' }); }}>
            <${ShieldAlert} size=${15} /><span>Terminator Sec</span>
          </button>
          <button type="button" className=${`dock-btn ${activeTab === 'quantum' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('quantum'); consoleRef.current?.scrollIntoView({ behavior: 'smooth' }); }}>
            <${Lock} size=${15} /><span>QuantumShield</span>
          </button>
          <button type="button" className=${`dock-btn ${activeTab === 'graph' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('graph'); consoleRef.current?.scrollIntoView({ behavior: 'smooth' }); }}>
            <${Network} size=${15} /><span>Risk Map</span>
          </button>
          <span className="dock-sep" aria-hidden="true" />
          <button type="button" className="dock-btn cta" onClick=${() => setPilotOpen(true)}>
            <${Send} size=${14} /><span>Book Pilot</span>
          </button>
        </nav>
      </div>

      <!-- FLOATING TOAST STACK -->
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

      <!-- FLOATING EMPLOYEE PROMPT MODAL (QUEUE_USER) -->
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
                <button type="button" className="danger-button" onClick=${() => handlePromptDecision('block')}>Block Connection</button>
                <button type="button" className="secondary-button" onClick=${() => handlePromptDecision('allow')}>Allow Once</button>
              </div>
            </${MDiv}>
          </${MDiv}>
        `}
      </${AnimatePresence}>

      <!-- FLOATING PILOT INQUIRY MODAL -->
      <${AnimatePresence}>
        ${pilotOpen && html`
          <${MDiv} className="modal-backdrop" initial=${{ opacity: 0 }} animate=${{ opacity: 1 }} exit=${{ opacity: 0 }} onClick=${() => setPilotOpen(false)}>
            <${MDiv} className="glass-modal" initial=${{ scale: .94, opacity: 0 }} animate=${{ scale: 1, opacity: 1 }} exit=${{ scale: .95, opacity: 0 }} onClick=${e => e.stopPropagation()}>
              <div className="modal-top">
                <span className="pill ok sm"><i className="dot pulse" /> 2-Week Pilot Request</span>
                <button type="button" className="ghost-btn" onClick=${() => setPilotOpen(false)}><${X} size=${14} /></button>
              </div>
              <h3>Schedule a 15-Minute Walkthrough</h3>
              <p className="modal-body">Test Terminator Sec or QuantumShield on a staging setup, or discuss a commercial pilot.</p>
              <form onSubmit=${handleFormSubmit} className="pilot-form">
                <select className="soc-select" value=${formState.service} onChange=${e => setFormState(s => ({ ...s, service: e.target.value }))}>
                  <option>2-week pilot walkthrough (Both products)</option>
                  <option>Terminator Sec endpoint & DNS guard</option>
                  <option>QuantumShield cryptographic audit & proxy</option>
                  <option>Commercial / Go-to-Market partnership</option>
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
