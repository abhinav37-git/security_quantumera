import React, { useState, useEffect, useRef, useMemo } from 'react';
import { createRoot } from 'react-dom/client';
import htm from 'htm';
import { motion, AnimatePresence } from 'framer-motion';
import {
  Shield, ShieldAlert, ShieldCheck, Zap, Lock, Cpu, Network, Play,
  Sparkles, Terminal, Download, ArrowRight, CheckCircle2, AlertTriangle,
  X, Sun, Moon, Menu, Globe, Activity, Send, Layers
} from 'lucide-react';

const html = htm.bind(React.createElement);
const MDiv = motion.div;
const MTr = motion.tr;

/* -------------------------------------------------------------------------- */
/* 1. Data & Threat / PQC Engines                                             */
/* -------------------------------------------------------------------------- */

const THREAT_PRESETS = [
  {
    id: 'lockbit',
    label: 'LockBit Ransomware Gateway',
    domain: 'lockbit-leak.onion.to',
    category: 'RANSOMWARE',
    severity: 10,
    badge: 'crit',
    hint: 'Known ransomware leak/extortion endpoint—blocked before TCP socket opens.'
  },
  {
    id: 'phish',
    label: 'Fake Bank Login Page',
    domain: 'secure-banking-verify-login.com',
    category: 'PHISHING',
    severity: 6,
    badge: 'warn',
    hint: 'Mimics banking/login keywords on an untrusted host—prompts user first.'
  },
  {
    id: 'dga',
    label: 'Botnet Random Domain (DGA)',
    domain: 'xkjh298fasd98f723kjhfa987sdf.biz',
    category: 'DGA_ANOMALY',
    severity: 9,
    badge: 'crit',
    hint: 'High Shannon entropy algorithmic domain—dropped automatically on host.'
  },
  {
    id: 'emotet',
    label: 'Emotet C2 Beacon',
    domain: 'c2-beacon.darknet-rat.ru',
    category: 'C2_SERVER',
    severity: 10,
    badge: 'crit',
    hint: 'Local Radix Trie blocklist match—zero external DNS query sent.'
  },
  {
    id: 'safe',
    label: 'Trusted Engineering Site',
    domain: 'github.com',
    category: 'BENIGN',
    severity: 1,
    badge: 'ok',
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
      state: 'block',
      severity: 10,
      kicker: 'Blocked on Host',
      title: 'Connection dropped before socket opened.',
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
      state: 'ask',
      severity: 6,
      kicker: 'Prompt Employee',
      title: 'Suspicious login page—asking user before opening.',
      why: `${domain} uses sensitive login/banking wording on an unverified domain. Terminator Sec surfaces an interactive confirmation prompt instead of silently allowing.`,
      detail: 'Lexical phishing heuristic · Prompt',
      latency: `${ms}ms`
    };
  }

  if (ent > 3.85 || domain.length > 32) {
    const ms = (performance.now() - start + 0.11).toFixed(2);
    return {
      domain,
      action: 'AUTO_BLOCK',
      state: 'block',
      severity: 9,
      kicker: 'Blocked · DGA Anomaly',
      title: 'Machine-generated botnet domain stopped.',
      why: `${domain} scored high lexical entropy (${ent.toFixed(2)} bits). Blocked locally as a likely Command & Control beacon.`,
      detail: `Shannon entropy ${ent.toFixed(2)} > 3.85`,
      latency: `${ms}ms`
    };
  }

  const ms = (performance.now() - start + 0.07).toFixed(2);
  return {
    domain,
    action: 'ALLOW',
    state: 'allow',
    severity: 1,
    kicker: 'Allowed',
    title: 'Clean domain resolved normally.',
    why: `${domain} cleared the blocklist and lexical checks (entropy ${ent.toFixed(2)}). Forwarded to upstream resolver.`,
    detail: `Clean · Entropy ${ent.toFixed(2)}`,
    latency: `${ms}ms`
  };
}

const CBOM_FINDINGS = [
  { component: 'TLS API Gateway', algo: 'RSA-2048', usage: 'Session key exchange', status: 'Plan', badge: 'danger', rec: 'Place QuantumShield hybrid ML-KEM proxy in front—no backend rewrite.' },
  { component: 'Firmware Updater', algo: 'ECDSA P-256', usage: 'Release code signing', status: 'Plan', badge: 'danger', rec: 'Upgrade signatures to ML-DSA-87 or stateful LMS (RFC 8554).' },
  { component: 'Customer Database', algo: 'AES-128-GCM', usage: 'Data at rest', status: 'Watch', badge: 'warning', rec: 'Symmetric cipher—safe from Shor; bump to AES-256 on next cycle.' },
  { component: 'Internal Trust Root', algo: 'RSA-4096', usage: 'Certificate Authority', status: 'Plan', badge: 'danger', rec: 'Issue dual ECDSA + ML-DSA-87 hybrid X.509 certificates.' },
  { component: 'QuantumShield Edge', algo: 'X25519 + ML-KEM-768', usage: 'Post-quantum TLS edge', status: 'Ready', badge: 'success', rec: 'Already quantum-ready; protects legacy services behind the gateway.' }
];

const GRAPH_BASE_NODES = [
  { id: 'terminator', label: 'Terminator Sec', kind: 'product', x: 150, y: 95, note: 'On-device DNS & endpoint agent blocking malicious connections in <10ms.' },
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

/* -------------------------------------------------------------------------- */
/* 2. Animated Canvas Cyber Mesh Backdrop                                     */
/* -------------------------------------------------------------------------- */

function MeshCanvas({ pulseTone }) {
  const canvasRef = useRef(null);
  const toneRef = useRef(pulseTone);
  toneRef.current = pulseTone;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const ctx = canvas.getContext('2d');
    let raf = 0;
    let w = (canvas.width = window.innerWidth);
    let h = (canvas.height = window.innerHeight);

    const count = Math.min(48, Math.max(20, Math.floor(w / 32)));
    const pts = Array.from({ length: count }, () => ({
      x: Math.random() * w,
      y: Math.random() * h,
      vx: (Math.random() - 0.5) * 0.35,
      vy: (Math.random() - 0.5) * 0.35,
      r: 1.4 + Math.random() * 1.4
    }));

    const onResize = () => {
      w = canvas.width = window.innerWidth;
      h = canvas.height = window.innerHeight;
    };
    window.addEventListener('resize', onResize);

    const render = () => {
      ctx.clearRect(0, 0, w, h);
      const isLight = document.documentElement.getAttribute('data-theme') === 'light';
      const tone = toneRef.current;
      const rgb = tone === 'crit' ? '244, 63, 94' : tone === 'warn' ? '245, 158, 11' : tone === 'cyan' ? '56, 189, 248' : '16, 185, 129';
      const baseAlpha = isLight ? 0.16 : 0.28;

      for (let i = 0; i < pts.length; i++) {
        const p = pts[i];
        if (!reduce) {
          p.x += p.vx;
          p.y += p.vy;
          if (p.x < 0 || p.x > w) p.vx *= -1;
          if (p.y < 0 || p.y > h) p.vy *= -1;
        }
        ctx.beginPath();
        ctx.arc(p.x, p.y, p.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${rgb}, ${baseAlpha + 0.15})`;
        ctx.fill();

        for (let j = i + 1; j < pts.length; j++) {
          const q = pts[j];
          const dx = p.x - q.x;
          const dy = p.y - q.y;
          const dist = Math.hypot(dx, dy);
          if (dist < 145) {
            ctx.beginPath();
            ctx.moveTo(p.x, p.y);
            ctx.lineTo(q.x, q.y);
            ctx.strokeStyle = `rgba(${rgb}, ${(1 - dist / 145) * (isLight ? 0.12 : 0.18)})`;
            ctx.lineWidth = 1;
            ctx.stroke();
          }
        }
      }
      if (!reduce) raf = requestAnimationFrame(render);
    };

    render();
    return () => {
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', onResize);
    };
  }, []);

  return html`<canvas ref=${canvasRef} className="mesh-canvas" aria-hidden="true" />`;
}

/* -------------------------------------------------------------------------- */
/* 3. Main Interactive Web App                                                */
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
  const [theme, setTheme] = useState(() => document.documentElement.getAttribute('data-theme') || 'dark');
  const [activeTab, setActiveTab] = useState(getInitialTab);
  const [mobileMenu, setMobileMenu] = useState(false);
  const [pulseTone, setPulseTone] = useState('ok');

  // Floating UI states
  const [toasts, setToasts] = useState([]);
  const [promptModal, setPromptModal] = useState(null);
  const [pilotOpen, setPilotOpen] = useState(false);
  const [tourRunning, setTourRunning] = useState(false);

  // Terminator Sec state
  const [domainInput, setDomainInput] = useState('c2-beacon.darknet-rat.ru');
  const [dnsRail, setDnsRail] = useState('idle');
  const [dnsResult, setDnsResult] = useState(null);
  const [dnsLogs, setDnsLogs] = useState([
    { time: '00:00:00', action: 'READY', state: 'allow', detail: 'In-memory Radix Trie & DGA engine active. Zero cloud egress.', latency: '—' }
  ]);
  const [dnsMetrics, setDnsMetrics] = useState({ checked: 0, blocked: 0 });

  // QuantumShield state
  const [handshakeRunning, setHandshakeRunning] = useState(false);
  const [handshakeOutput, setHandshakeOutput] = useState(null);
  const [handshakeCount, setHandshakeCount] = useState(1428);
  const [auditRunning, setAuditRunning] = useState(false);
  const [auditProgress, setAuditProgress] = useState(0);
  const [auditStage, setAuditStage] = useState('idle');
  const [auditRows, setAuditRows] = useState([]);

  // Risk Graph state
  const [graphQuery, setGraphQuery] = useState('');
  const [graphAnswer, setGraphAnswer] = useState({
    title: 'Click any node or choose a question below',
    why: 'Test a threat in Terminator Sec or run the QuantumShield audit first to stream live results directly into this topology.'
  });
  const [hotNodes, setHotNodes] = useState(new Set());
  const [lastDnsNode, setLastDnsNode] = useState(null);
  const [hasAuditNodes, setHasAuditNodes] = useState(false);

  // Contact form state
  const [formState, setFormState] = useState({
    service: '2-week pilot walkthrough (Both products)',
    name: '',
    email: '',
    message: ''
  });
  const [formFeedback, setFormFeedback] = useState(null);
  const [submitting, setSubmitting] = useState(false);

  const consoleRef = useRef(null);

  const pushToast = (kind, title, msg) => {
    const id = Date.now() + Math.random();
    setToasts(prev => [...prev.slice(-2), { id, kind, title, msg }]);
    window.setTimeout(() => {
      setToasts(prev => prev.filter(t => t.id !== id));
    }, 4200);
  };

  const toggleTheme = () => {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('velith-theme', next); } catch (e) {}
    const meta = document.getElementById('theme-color');
    if (meta) meta.setAttribute('content', next === 'light' ? '#f8fafc' : '#050811');
  };

  /* --- Terminator Sec Runner --- */
  const runDomainCheck = (rawTarget, showModalIfFlagged = true) => {
    const res = evaluateDomain(rawTarget ?? domainInput);
    if (!res) return;
    setDomainInput(res.domain);
    setDnsRail('intercept');
    window.setTimeout(() => setDnsRail('score'), 140);
    window.setTimeout(() => {
      setDnsRail('done');
      setDnsResult(res);
      setDnsMetrics(m => ({
        checked: m.checked + 1,
        blocked: m.blocked + (res.action === 'ALLOW' ? 0 : 1)
      }));
      const time = new Date().toISOString().split('T')[1].slice(0, 8);
      setDnsLogs(prev => [
        { time, action: res.action, state: res.state, detail: `${res.domain} · ${res.detail}`, latency: res.latency },
        ...prev.slice(0, 7)
      ]);
      setPulseTone(res.state === 'block' ? 'crit' : res.state === 'ask' ? 'warn' : 'ok');
      setLastDnsNode(res);

      if (res.action === 'QUEUE_USER' && showModalIfFlagged) {
        setPromptModal(res);
      } else {
        pushToast(
          res.state === 'block' ? 'crit' : 'ok',
          res.action === 'AUTO_BLOCK' ? `Blocked ${res.domain}` : `Allowed ${res.domain}`,
          `${res.detail} (${res.latency})`
        );
      }
    }, 320);
  };

  const handlePromptDecision = (choice) => {
    if (!promptModal) return;
    const d = promptModal.domain;
    setPromptModal(null);
    pushToast(
      choice === 'block' ? 'crit' : 'ok',
      choice === 'block' ? `Permanently Blocked ${d}` : `Allowed Once: ${d}`,
      'Policy saved locally to host agent.'
    );
  };

  /* --- QuantumShield Proxy Handshake --- */
  const runHybridHandshake = () => {
    if (handshakeRunning) return;
    setHandshakeRunning(true);
    setHandshakeOutput(null);
    setPulseTone('cyan');
    window.setTimeout(() => {
      const ms = (1.35 + Math.random() * 0.45).toFixed(2);
      setHandshakeCount(c => c + 1);
      setHandshakeOutput(
        `HTTP/2 200 OK\nServer: QuantumShield-AgileProxy/2.0\nTLS-Protocol: TLSv1.3 Post-Quantum Hybrid\nKey-Exchange: X25519_MLKEM768 (NIST FIPS 203)\nCipher-Suite: TLS_AES_256_GCM_SHA384\nHandshake-Time: ${ms}ms\nBackend-Target: http://legacy-core.internal:8080\nStatus: Legacy Backend Shielded (Zero Code Change)`
      );
      setHandshakeRunning(false);
      pushToast('cyan', 'Hybrid TLS Negotiated', `X25519 + ML-KEM-768 completed in ${ms}ms`);
    }, 620);
  };

  /* --- QuantumShield CBOM Audit --- */
  const runCbomAudit = () => {
    if (auditRunning) return;
    setAuditRunning(true);
    setAuditRows([]);
    setAuditProgress(15);
    setAuditStage('repos');
    setPulseTone('cyan');

    window.setTimeout(() => { setAuditProgress(45); setAuditStage('images'); }, 240);
    window.setTimeout(() => { setAuditProgress(75); setAuditStage('tls'); }, 500);
    window.setTimeout(() => {
      setAuditProgress(100);
      setAuditStage('done');
      setAuditRows(CBOM_FINDINGS);
      setAuditRunning(false);
      setHasAuditNodes(true);
      pushToast('ok', 'CBOM Audit Complete', '3 systems flagged for drop-in proxy upgrade; 1 edge ready.');
    }, 820);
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
          algorithmProperties: {
            name: item.algo,
            postQuantumReady: item.status === 'Ready'
          }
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

  /* --- 1-Click Guided Auto-Tour --- */
  const runGuidedTour = () => {
    if (tourRunning) return;
    setTourRunning(true);
    consoleRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    setActiveTab('terminator');
    runDomainCheck('c2-beacon.darknet-rat.ru', false);

    window.setTimeout(() => {
      setActiveTab('quantum');
      runHybridHandshake();
    }, 1500);

    window.setTimeout(() => {
      runCbomAudit();
      setTourRunning(false);
    }, 2600);
  };

  /* --- Graph Computed Nodes & Q&A --- */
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
        kind: lastDnsNode.state === 'allow' ? 'ready' : 'concern',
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
          kind: f.status === 'Ready' ? 'ready' : 'name',
          x: 145 + idx * 170,
          y: 635,
          note: `${f.component} uses ${f.algo} (${f.usage}). ${f.rec}`
        });
        edges.push({ from: 'quantum', to: id, label: 'audited' });
        edges.push({ from: id, to: algoId, label: f.status === 'Ready' ? 'protected' : 'uses' });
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
        setGraphAnswer({ title: 'No domain tested yet', why: 'Run a check in Threat Guard first, and it will link straight into this graph.' });
        return;
      }
      setHotNodes(new Set(['query:last', 'decision:last', 'blocklist', 'generated', 'wording']));
      setGraphAnswer({ title: `${lastDnsNode.domain} → ${lastDnsNode.action}`, why: lastDnsNode.why });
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

    const match = Array.from(graphData.nodes.values()).find(n =>
      `${n.label} ${n.note}`.toLowerCase().includes(lower.split(' ')[0])
    );
    if (match) {
      setHotNodes(new Set([match.id]));
      setGraphAnswer({ title: match.label, why: match.note });
    } else {
      setHotNodes(new Set());
      setGraphAnswer({ title: 'Try clicking a node or preset question', why: 'Ask about quantum exposure, what to fix first, or the last blocked link.' });
    }
  };

  /* --- Pilot / Contact Submission --- */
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
        setFormFeedback({ kind: 'err', text: data.error || 'Could not send right now. Please try again shortly.' });
      } else {
        setFormFeedback({ kind: 'ok', text: `Request received—we will reply to ${formState.email} within 4 business hours.` });
        setFormState(s => ({ ...s, name: '', email: '', message: '' }));
        pushToast('ok', 'Pilot Request Sent', 'We will get back to you within 4 business hours.');
      }
    } catch {
      setFormFeedback({ kind: 'err', text: 'Network error sending request. Please try again.' });
    } finally {
      setSubmitting(false);
    }
  };

  const activePresetHint = THREAT_PRESETS.find(p => p.domain === domainInput.trim().toLowerCase())?.hint
    || 'Press "Check Risk" to evaluate this domain locally on-device.';

  return html`
    <div className="app-shell">
      <${MeshCanvas} pulseTone=${pulseTone} />

      <!-- IN-FLOW HEADER (position: relative) -->
      <header className="topbar">
        <div className="topbar-inner">
          <a href="#top" className="brand-emblem" aria-label="Home">
            <span className="emblem-box"><${Shield} size=${18} /></span>
            <span className="live-pill mono"><span className="pulse-dot" /> WORKING MVP</span>
          </a>

          <nav className=${`top-nav ${mobileMenu ? 'is-open' : ''}`}>
            <button type="button" className=${`nav-chip ${activeTab === 'terminator' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('terminator'); setMobileMenu(false); }}>
              <${ShieldAlert} size=${14} /> Threat Guard
            </button>
            <button type="button" className=${`nav-chip ${activeTab === 'quantum' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('quantum'); setMobileMenu(false); }}>
              <${Lock} size=${14} /> Quantum Proxy
            </button>
            <button type="button" className=${`nav-chip ${activeTab === 'graph' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('graph'); setMobileMenu(false); }}>
              <${Network} size=${14} /> Risk Map
            </button>
          </nav>

          <div className="top-actions">
            <button type="button" className="btn btn-primary btn-sm" onClick=${() => setPilotOpen(true)}>
              Book 2-Week Pilot <${ArrowRight} size=${14} />
            </button>
            <button type="button" className="icon-btn" onClick=${toggleTheme} aria-label="Toggle theme">
              ${theme === 'dark' ? html`<${Sun} size=${16} />` : html`<${Moon} size=${16} />`}
            </button>
            <button type="button" className="icon-btn mobile-only" onClick=${() => setMobileMenu(m => !m)} aria-label="Menu">
              ${mobileMenu ? html`<${X} size=${16} />` : html`<${Menu} size=${16} />`}
            </button>
          </div>
        </div>
      </header>

      <!-- HERO COMMAND STAGE + FLOATING MINI-DEMOS -->
      <main className="main-stage" id="top">
        <section className="hero-stage">
          <div className="hero-copy">
            <span className="stage-badge mono"><${Sparkles} size=${13} /> Interactive Security Sandbox · No Install Required</span>
            <h1>Cyber defense & post-quantum trust, live.</h1>
            <p>Experience both built products directly in your browser—real-time endpoint threat blocking and zero-rewrite post-quantum encryption.</p>
          </div>

          <!-- 3 FLOATING INTERACTIVE WIDGETS -->
          <div className="floating-deck">
            <${MDiv} className="float-widget float-widget--green" whileHover=${{ y: -4 }} transition=${{ type: 'spring', stiffness: 320, damping: 22 }}>
              <div className="float-head">
                <span className="float-tag mono"><${Activity} size=${13} /> Terminator Sec</span>
                <span className="float-stat mono">&lt;0.1ms</span>
              </div>
              <p className="float-desc">Stops malware & phishing links on devices before sockets open.</p>
              <button type="button" className="float-cta" onClick=${() => { setActiveTab('terminator'); runDomainCheck('lockbit-leak.onion.to', false); }}>
                <${Zap} size=${14} /> Test Ransomware Block
              </button>
            </${MDiv}>

            <${MDiv} className="float-widget float-widget--cyan" whileHover=${{ y: -4 }} transition=${{ type: 'spring', stiffness: 320, damping: 22 }}>
              <div className="float-head">
                <span className="float-tag mono"><${Lock} size=${13} /> QuantumShield</span>
                <span className="float-stat mono">FIPS 203</span>
              </div>
              <p className="float-desc">Shields legacy apps with hybrid X25519 + ML-KEM-768 TLS.</p>
              <button type="button" className="float-cta float-cta--cyan" onClick=${() => { setActiveTab('quantum'); runHybridHandshake(); }}>
                <${Zap} size=${14} /> Ping PQC Proxy
              </button>
            </${MDiv}>

            <${MDiv} className="float-widget float-widget--accent" whileHover=${{ y: -4 }} transition=${{ type: 'spring', stiffness: 320, damping: 22 }}>
              <div className="float-head">
                <span className="float-tag mono"><${Layers} size=${13} /> Full Walkthrough</span>
                <span className="float-stat mono">30 sec</span>
              </div>
              <p className="float-desc">Auto-play threat blocking, hybrid handshake & CBOM audit.</p>
              <button type="button" className="float-cta float-cta--solid" onClick=${runGuidedTour} disabled=${tourRunning}>
                <${Play} size=${14} /> ${tourRunning ? 'Running Tour…' : 'Run Auto-Demo'}
              </button>
            </${MDiv}>
          </div>
        </section>

        <!-- MAIN GLASSMORPHIC APP WORKSPACE -->
        <section className="workspace-frame" ref=${consoleRef}>
          <div className="workspace-bar">
            <div className="win-dots" aria-hidden="true"><span /><span /><span /></div>
            <div className="seg-tabs" role="tablist">
              <button type="button" role="tab" aria-selected=${activeTab === 'terminator'} className=${`seg-btn ${activeTab === 'terminator' ? 'is-active' : ''}`} onClick=${() => setActiveTab('terminator')}>
                <${ShieldAlert} size=${15} />
                <span>Terminator Sec</span>
              </button>
              <button type="button" role="tab" aria-selected=${activeTab === 'quantum'} className=${`seg-btn ${activeTab === 'quantum' ? 'is-active' : ''}`} onClick=${() => setActiveTab('quantum')}>
                <${Lock} size=${15} />
                <span>QuantumShield</span>
              </button>
              <button type="button" role="tab" aria-selected=${activeTab === 'graph'} className=${`seg-btn ${activeTab === 'graph' ? 'is-active' : ''}`} onClick=${() => setActiveTab('graph')}>
                <${Network} size=${15} />
                <span>Risk Map</span>
              </button>
            </div>
            <button type="button" className="btn btn-ghost btn-sm hide-mobile" onClick=${() => setPilotOpen(true)}>
              Pilot Ready
            </button>
          </div>

          <div className="workspace-content">
            <${AnimatePresence} mode="wait">
              ${activeTab === 'terminator' && html`
                <${MDiv} key="tab-term" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -8 }} transition=${{ duration: 0.2 }}>
                  <div className="tab-banner">
                    <div>
                      <h2>Endpoint & DNS Threat Playground</h2>
                      <p>Inspects outbound connections locally on the host in under 10ms—zero browsing telemetry sent to external servers.</p>
                    </div>
                    <div className="rail-pills">
                      <span className=${`rail-pill ${dnsRail !== 'idle' ? 'is-on' : ''}`}>1. Intercept</span>
                      <span className=${`rail-pill ${dnsRail === 'score' || dnsRail === 'done' ? 'is-on' : ''}`}>2. Score</span>
                      <span className=${`rail-pill ${dnsRail === 'done' ? 'is-on' : ''}`}>3. Act</span>
                    </div>
                  </div>

                  <div className="app-grid">
                    <div className="panel-col">
                      <div className="input-group">
                        <label className="mono field-lbl">Target Domain / Connection</label>
                        <div className="input-join">
                          <input type="text" className="app-input" value=${domainInput} onInput=${e => setDomainInput(e.target.value)} onKeyDown=${e => e.key === 'Enter' && runDomainCheck()} placeholder="Type any domain..." />
                          <button type="button" className="btn btn-accent" onClick=${() => runDomainCheck()}>
                            <${Zap} size=${15} /> Evaluate
                          </button>
                        </div>
                        <span className="hint-line">${activePresetHint}</span>
                      </div>

                      <div className="preset-list">
                        ${THREAT_PRESETS.map(p => html`
                          <button key=${p.id} type="button" className=${`scenario-card ${domainInput.toLowerCase() === p.domain ? 'is-selected' : ''}`} onClick=${() => runDomainCheck(p.domain, true)}>
                            <div className="sc-top">
                              <span className="sc-title"><span className=${`dot dot--${p.badge}`} /> ${p.label}</span>
                              <span className=${`sev-tag sev--${p.badge} mono`}>${p.severity}/10</span>
                            </div>
                            <div className="sc-domain mono">${p.domain}</div>
                          </button>
                        `)}
                      </div>

                      <div className="hud-kpis">
                        <div className="hud-kpi"><span className="mono">Evaluated</span><strong>${dnsMetrics.checked}</strong></div>
                        <div className="hud-kpi"><span className="mono">Stopped / Flagged</span><strong>${dnsMetrics.blocked}</strong></div>
                        <div className="hud-kpi"><span className="mono">Cloud Egress</span><strong className="text-ok">0 KB</strong></div>
                      </div>
                    </div>

                    <div className="panel-col">
                      <${MDiv} key=${dnsResult ? dnsResult.domain + dnsResult.latency : 'idle'} initial=${{ scale: 0.98, opacity: 0.7 }} animate=${{ scale: 1, opacity: 1 }} className=${`decision-hud state-${dnsResult?.state || 'idle'}`}>
                        <div className="hud-top">
                          <span className="hud-kicker mono">${dnsResult ? dnsResult.kicker : 'Awaiting Query'}</span>
                          ${dnsResult && html`<span className="hud-ms mono">${dnsResult.latency}</span>`}
                        </div>
                        <h3>${dnsResult ? dnsResult.title : 'Select a threat card or click Evaluate.'}</h3>
                        <p>${dnsResult ? dnsResult.why : 'Malware & botnet domains drop instantly. Fake banking logins trigger a floating employee confirmation modal.'}</p>
                        ${dnsResult && html`
                          <div className="sev-bar-wrap">
                            <span className="mono">Severity ${dnsResult.severity}/10</span>
                            <div className="sev-track"><div className="sev-fill" style=${{ width: `${dnsResult.severity * 10}%` }} /></div>
                          </div>
                        `}
                      </${MDiv}>

                      <div className="terminal-box">
                        <div className="term-head">
                          <span className="mono"><${Terminal} size=${13} /> Host Enforcement Stream</span>
                          <span className="mono badge-ok">LOCAL ENGINE</span>
                        </div>
                        <div className="term-body">
                          ${dnsLogs.map((l, idx) => html`
                            <div key=${idx} className="term-row">
                              <span className="t-time mono">${l.time}</span>
                              <span className=${`t-act mono act--${l.state}`}>${l.action}</span>
                              <span className="t-det">${l.detail}</span>
                              <span className="t-ms mono">${l.latency}</span>
                            </div>
                          `)}
                        </div>
                      </div>
                    </div>
                  </div>
                </${MDiv}>
              `}

              ${activeTab === 'quantum' && html`
                <${MDiv} key="tab-q" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -8 }} transition=${{ duration: 0.2 }}>
                  <div className="tab-banner">
                    <div>
                      <h2>QuantumShield · Hybrid TLS Proxy & CBOM Studio</h2>
                      <p>Find vulnerable classical RSA/ECC locks and shield legacy apps behind NIST FIPS 203 (ML-KEM-768) with zero application rewrites.</p>
                    </div>
                    <div className="banner-btns">
                      <button type="button" className="btn btn-cyan" onClick=${runHybridHandshake} disabled=${handshakeRunning}>
                        <${Zap} size=${15} /> ${handshakeRunning ? 'Negotiating ML-KEM…' : 'Test Hybrid Handshake'}
                      </button>
                      <button type="button" className="btn btn-accent" onClick=${runCbomAudit} disabled=${auditRunning}>
                        <${Play} size=${15} /> ${auditRunning ? 'Scanning…' : 'Run CBOM Audit'}
                      </button>
                    </div>
                  </div>

                  <!-- ANIMATED HANDSHAKE PACKET FLOW -->
                  <div className="proxy-flow">
                    <div className="flow-node">
                      <span className="mono">Client Browsers</span>
                      <strong>Classical + PQC</strong>
                    </div>
                    <div className=${`flow-wire ${handshakeRunning || handshakeOutput ? 'is-live' : ''}`}><span className="packet-dot" /></div>
                    <div className="flow-node flow-node--core">
                      <span className="mono">QuantumShield Edge</span>
                      <strong>X25519 + ML-KEM-768</strong>
                    </div>
                    <div className=${`flow-wire ${handshakeRunning || handshakeOutput ? 'is-live' : ''}`}><span className="packet-dot" /></div>
                    <div className="flow-node">
                      <span className="mono">Legacy Backend</span>
                      <strong>Zero Code Change</strong>
                    </div>
                  </div>

                  ${handshakeOutput && html`
                    <${MDiv} initial=${{ opacity: 0, height: 0 }} animate=${{ opacity: 1, height: 'auto' }} className="handshake-term">
                      <div className="term-head">
                        <span className="mono"><${CheckCircle2} size=${13} /> Live Hybrid TLS Handshake Trace (#${handshakeCount})</span>
                        <span className="mono badge-ok">NIST FIPS 203</span>
                      </div>
                      <pre>${handshakeOutput}</pre>
                    </${MDiv}>
                  `}

                  <div className="hud-kpis hud-kpis--mb">
                    <div className="hud-kpi"><span className="mono">Key Exchange</span><strong>X25519_MLKEM768</strong></div>
                    <div className="hud-kpi"><span className="mono">Exposed Systems</span><strong>${auditRows.length ? '3 Systems' : '—'}</strong></div>
                    <div className="hud-kpi"><span className="mono">Shielded Edges</span><strong className="text-ok">${auditRows.length ? '1 Active' : `${handshakeCount} Handshakes`}</strong></div>
                  </div>

                  <div className="audit-bar">
                    <span className="mono">${auditStage === 'idle' ? 'Click "Run CBOM Audit" to inspect sample enterprise infrastructure.' : auditStage === 'done' ? 'Audit Complete · 3 upgrades mapped to drop-in proxy' : `Scanning ${auditStage}…`}</span>
                    ${auditRows.length > 0 && html`
                      <button type="button" className="btn btn-outline btn-sm" onClick=${downloadCycloneDx}>
                        <${Download} size=${14} /> Export CycloneDX 1.6
                      </button>
                    `}
                  </div>

                  <div className="prog-track"><div className="prog-fill" style=${{ width: `${auditProgress}%` }} /></div>

                  <div className="cbom-cards-wrap">
                    <table className="modern-table">
                      <thead>
                        <tr><th>System</th><th>Algorithm</th><th>Usage</th><th>Status</th><th>Zero-Rewrite Path</th></tr>
                      </thead>
                      <tbody>
                        ${auditRows.length === 0 ? html`
                          <tr><td colSpan="5" className="empty-cell">Click "Run CBOM Audit" or "Test Hybrid Handshake" above to inspect live cryptography data.</td></tr>
                        ` : auditRows.map((r, i) => html`
                          <${MTr} key=${r.component} initial=${{ opacity: 0, y: 6 }} animate=${{ opacity: 1, y: 0 }} transition=${{ delay: i * 0.06 }}>
                            <td data-label="System" className="cell-strong">${r.component}</td>
                            <td data-label="Algorithm" className="mono cell-cyan">${r.algo}</td>
                            <td data-label="Usage">${r.usage}</td>
                            <td data-label="Status"><span className=${`status-chip chip--${r.badge}`}>${r.status}</span></td>
                            <td data-label="Migration">${r.rec}</td>
                          </${MTr}>
                        `)}
                      </tbody>
                    </table>
                  </div>
                </${MDiv}>
              `}

              ${activeTab === 'graph' && html`
                <${MDiv} key="tab-g" initial=${{ opacity: 0, y: 8 }} animate=${{ opacity: 1, y: 0 }} exit=${{ opacity: 0, y: -8 }} transition=${{ duration: 0.2 }}>
                  <div className="tab-banner">
                    <div>
                      <h2>Unified Risk Topology</h2>
                      <p>Trace how endpoint protection and post-quantum migration connect. Click any node or ask a question.</p>
                    </div>
                  </div>

                  <div className="graph-bar">
                    <div className="input-join">
                      <input type="text" className="app-input" value=${graphQuery} onInput=${e => setGraphQuery(e.target.value)} onKeyDown=${e => e.key === 'Enter' && askGraph()} placeholder="Ask e.g. What should we fix first?" />
                      <button type="button" className="btn btn-accent" onClick=${() => askGraph()}>Walk Graph</button>
                    </div>
                    <div className="chip-row">
                      ${[
                        ['Why was that link blocked?', 'Why was the last name decided that way?'],
                        ['What can quantum break?', 'What does Shor threaten?'],
                        ['What to fix first?', 'What should we migrate first?'],
                        ['What is already protected?', 'What is already hybrid?']
                      ].map(([label, q]) => html`
                        <button key=${label} type="button" className="q-chip" onClick=${() => askGraph(q)}>${label}</button>
                      `)}
                    </div>
                  </div>

                  <div className="decision-hud state-allow" style=${{ marginBottom: '14px' }}>
                    <span className="hud-kicker mono">Graph Insight</span>
                    <h3>${graphAnswer.title}</h3>
                    <p>${graphAnswer.why}</p>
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
          </div>
        </section>
      </main>

      <!-- FLOATING BOTTOM APP DOCK -->
      <div className="floating-dock-wrap">
        <nav className="floating-dock" aria-label="Quick switch">
          <button type="button" className=${`dock-btn ${activeTab === 'terminator' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('terminator'); consoleRef.current?.scrollIntoView({ behavior: 'smooth' }); }}>
            <${ShieldAlert} size=${16} /><span>Threat Guard</span>
          </button>
          <button type="button" className=${`dock-btn ${activeTab === 'quantum' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('quantum'); consoleRef.current?.scrollIntoView({ behavior: 'smooth' }); }}>
            <${Lock} size=${16} /><span>Quantum Proxy</span>
          </button>
          <button type="button" className=${`dock-btn ${activeTab === 'graph' ? 'is-active' : ''}`} onClick=${() => { setActiveTab('graph'); consoleRef.current?.scrollIntoView({ behavior: 'smooth' }); }}>
            <${Network} size=${16} /><span>Risk Map</span>
          </button>
          <span className="dock-sep" aria-hidden="true" />
          <button type="button" className="dock-btn dock-btn--accent" onClick=${() => setPilotOpen(true)}>
            <${Send} size=${15} /><span>Book Pilot</span>
          </button>
        </nav>
      </div>

      <!-- FLOATING TOAST NOTIFICATIONS -->
      <div className="toast-stack" aria-live="polite">
        <${AnimatePresence}>
          ${toasts.map(t => html`
            <${MDiv} key=${t.id} initial=${{ opacity: 0, x: 40, scale: 0.95 }} animate=${{ opacity: 1, x: 0, scale: 1 }} exit=${{ opacity: 0, x: 40, scale: 0.95 }} className=${`toast-item toast--${t.kind}`}>
              <div className="toast-title">${t.title}</div>
              <div className="toast-msg">${t.msg}</div>
            </${MDiv}>
          `)}
        </${AnimatePresence}>
      </div>

      <!-- FLOATING AGENT DECISION MODAL (QUEUE_USER) -->
      <${AnimatePresence}>
        ${promptModal && html`
          <${MDiv} className="modal-backdrop" initial=${{ opacity: 0 }} animate=${{ opacity: 1 }} exit=${{ opacity: 0 }} onClick=${() => setPromptModal(null)}>
            <${MDiv} className="glass-modal" initial=${{ scale: 0.92, opacity: 0, y: 16 }} animate=${{ scale: 1, opacity: 1, y: 0 }} exit=${{ scale: 0.94, opacity: 0, y: 12 }} onClick=${e => e.stopPropagation()}>
              <div className="modal-top">
                <span className="modal-badge mono"><${AlertTriangle} size=${14} /> EMPLOYEE PROMPT · SEVERITY ${promptModal.severity}/10</span>
                <button type="button" className="icon-btn" onClick=${() => setPromptModal(null)}><${X} size=${16} /></button>
              </div>
              <h3>Unverified Login Domain Intercepted</h3>
              <p className="modal-domain mono">${promptModal.domain}</p>
              <p className="modal-body">${promptModal.why}</p>
              <div className="modal-actions">
                <button type="button" className="btn btn-rose" onClick=${() => handlePromptDecision('block')}>Block Connection</button>
                <button type="button" className="btn btn-outline" onClick=${() => handlePromptDecision('allow')}>Allow Once</button>
              </div>
            </${MDiv}>
          </${MDiv}>
        `}
      </${AnimatePresence}>

      <!-- FLOATING PILOT & CONTACT DRAWER MODAL -->
      <${AnimatePresence}>
        ${pilotOpen && html`
          <${MDiv} className="modal-backdrop" initial=${{ opacity: 0 }} animate=${{ opacity: 1 }} exit=${{ opacity: 0 }} onClick=${() => setPilotOpen(false)}>
            <${MDiv} className="glass-modal glass-modal--wide" initial=${{ scale: 0.94, opacity: 0, y: 20 }} animate=${{ scale: 1, opacity: 1, y: 0 }} exit=${{ scale: 0.95, opacity: 0, y: 12 }} onClick=${e => e.stopPropagation()}>
              <div className="modal-top">
                <span className="modal-badge modal-badge--ok mono"><${ShieldCheck} size=${14} /> 2-WEEK PILOT PROGRAM · WORKING MVP</span>
                <button type="button" className="icon-btn" onClick=${() => setPilotOpen(false)}><${X} size=${16} /></button>
              </div>
              <h3>Request a 15-Minute Walkthrough or Pilot</h3>
              <p className="modal-body">Week 1: Audit staging systems & endpoints. Week 2: Deploy drop-in QuantumShield proxy or Terminator Sec agent with an executive compliance report.</p>

              <form onSubmit=${handleFormSubmit} className="pilot-form">
                <select className="app-input" value=${formState.service} onChange=${e => setFormState(s => ({ ...s, service: e.target.value }))}>
                  <option>2-week pilot walkthrough (Both products)</option>
                  <option>Terminator Sec endpoint & DNS guard</option>
                  <option>QuantumShield cryptographic audit & proxy</option>
                  <option>Commercial / Go-to-Market partnership</option>
                </select>
                <div className="form-2col">
                  <input type="text" className="app-input" placeholder="Your name / company" required value=${formState.name} onInput=${e => setFormState(s => ({ ...s, name: e.target.value }))} />
                  <input type="email" className="app-input" placeholder="Work email" required value=${formState.email} onInput=${e => setFormState(s => ({ ...s, email: e.target.value }))} />
                </div>
                <textarea className="app-input" rows="3" placeholder="What would you like to explore?" value=${formState.message} onInput=${e => setFormState(s => ({ ...s, message: e.target.value }))} />
                <button type="submit" className="btn btn-accent" disabled=${submitting}>
                  ${submitting ? 'Sending…' : 'Send Request'}
                </button>
                ${formFeedback && html`
                  <div className=${`form-note ${formFeedback.kind}` }>${formFeedback.text}</div>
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
