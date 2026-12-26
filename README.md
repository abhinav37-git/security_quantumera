<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/hero-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/hero-light.svg" />
  <img alt="Security in Quantum Era — Post-Quantum Cryptographic Migration and Sub-10ms Zero-Trust Defense" src=".github/assets/hero-dark.svg" width="100%" />
</picture>

<br/>

[![License: MIT](https://img.shields.io/badge/LICENSE-MIT-6366F1?style=flat-square)](LICENSE)
[![Go](https://img.shields.io/badge/GO-1.24%20%7C%201.25-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Python](https://img.shields.io/badge/PYTHON-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![Next.js](https://img.shields.io/badge/NEXT.JS-16.2-121218?style=flat-square&logo=nextdotjs&logoColor=white)](https://nextjs.org/)
[![TypeScript](https://img.shields.io/badge/TYPESCRIPT-5.X-3178C6?style=flat-square&logo=typescript&logoColor=white)](https://www.typescriptlang.org/)
[![PRs Welcome](https://img.shields.io/badge/PRS-WELCOME-34D399?style=flat-square)](CONTRIBUTING.md)
[![Live Showcase](https://img.shields.io/badge/LIVE%20DEMO-VELITHSOFTWARE.VERCEL.APP-22D3EE?style=flat-square&logo=vercel&logoColor=09090B)](https://velithsoftware.vercel.app)

<p>
  <a href="#the-challenge"><b>Overview</b></a> &nbsp;·&nbsp;
  <a href="#platform-pillars"><b>Projects</b></a> &nbsp;·&nbsp;
  <a href="#system-architecture"><b>Architecture</b></a> &nbsp;·&nbsp;
  <a href="#technical-capabilities"><b>Capabilities</b></a> &nbsp;·&nbsp;
  <a href="#quick-start"><b>Quick Start</b></a> &nbsp;·&nbsp;
  <a href="#community--governance"><b>Contributing</b></a>
</p>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/stats-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/stats-light.svg" />
  <img alt="Key Metrics: Under 10ms decision latency, NIST PQC primitives, CycloneDX 1.7 CBOM, Zero telemetry" src=".github/assets/stats-dark.svg" width="100%" />
</picture>

</div>

<br/>

<img src=".github/assets/divider.svg" width="100%" alt="" />

<h2 id="the-challenge">The Challenge</h2>

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>Harvest Now, Decrypt Later</h3>
      <p>Quantum computers running Shor's algorithm will break classical asymmetric cryptography (<code>RSA</code>, <code>ECC</code>, <code>Diffie-Hellman</code>). Adversaries are already archiving encrypted traffic today to decrypt once cryptographically relevant quantum computers arrive.</p>
      <p><sub><b>Urgency:</b> Long-lived secrets, firmware, and PKI roots must transition now—without halting legacy infrastructure.</sub></p>
    </td>
    <td width="50%" valign="top">
      <h3>Our Defensive Response</h3>
      <ul>
        <li><b>Crypto Agility:</b> Wrap legacy services in hybrid <code>X25519 + ML-KEM-768</code> TLS and emit CycloneDX <code>1.7</code> CBOM inventories.</li>
        <li><b>Hybrid Trust:</b> Issue X.509 certificates pairing ECDSA with <code>ML-DSA-87</code> or <code>LMS</code>, plus stateful RFC 8554 code signing.</li>
        <li><b>Edge Containment:</b> Score DNS, process, and file events locally in under <code>10 ms</code> with zero outbound telemetry.</li>
      </ul>
    </td>
  </tr>
</table>

<br/>

<img src=".github/assets/divider.svg" width="100%" alt="" />

<h2 id="platform-pillars">Platform Pillars</h2>

<table>
  <tr>
    <td width="33%" valign="top">
      <h3>QuantumShield</h3>
      <p><sub><code>projects/quantum_pqc</code> · <b>PQC Migration</b></sub></p>
      <p>End-to-end post-quantum migration platform: hybrid TLS reverse proxy, automated CBOM scanner, hybrid Certificate Authority, stateful LMS code signer, and Trust Center UI.</p>
      <p>
        <code>Go 1.24</code> <code>Python 3.12</code> <code>Next.js 16</code><br/>
        <code>PostgreSQL 16</code> <code>Redis 7</code> <code>Swift</code>
      </p>
      <a href="./projects/quantum_pqc/README.md"><b>Explore QuantumShield →</b></a>
    </td>
    <td width="33%" valign="top">
      <h3>Terminator Sec</h3>
      <p><sub><code>projects/terminator_sec</code> · <b>Endpoint Defense</b></sub></p>
      <p>Sub-10ms zero-trust endpoint agent combining UDP/TCP/DoH DNS interception, Radix Trie &amp; Bloom filter lookup, DGA entropy scoring, and a live SOC dashboard.</p>
      <p>
        <code>Go 1.25</code> <code>React 18</code> <code>Vite 5</code><br/>
        <code>Tailwind</code> <code>miekg/dns</code> <code>Swift</code>
      </p>
      <a href="./projects/terminator_sec/README.md"><b>Explore Terminator Sec →</b></a>
    </td>
    <td width="33%" valign="top">
      <h3>Velith Showcase</h3>
      <p><sub><code>portfolio</code> · <b>3D Visualization</b></sub></p>
      <p>Interactive web showcase illustrating live quantum risk topology, end-to-end defensive checkpoints, and system architecture in a dark obsidian Three.js stage.</p>
      <p>
        <code>HTML5</code> <code>CSS3</code> <code>JavaScript</code><br/>
        <code>Three.js</code> <code>Vercel</code> <code>GLB</code>
      </p>
      <a href="https://velithsoftware.vercel.app"><b>Launch Live Demo →</b></a>
    </td>
  </tr>
</table>

<br/>

<img src=".github/assets/divider.svg" width="100%" alt="" />

<h2 id="system-architecture">System Architecture</h2>

<p>Each pillar operates independently and composes into a layered defense path—from endpoint DNS interception through the post-quantum TLS gateway.</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/architecture-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/architecture-light.svg" />
    <img alt="Ecosystem Architecture: Endpoint Boundary (Terminator Sec) flowing into PQC Gateway (QuantumShield) and Protected Backend Services" src=".github/assets/architecture-dark.svg" width="100%" />
  </picture>
</p>

<details>
  <summary><sub><b>View editable Mermaid source</b></sub></summary>

```mermaid
flowchart LR
    Client["Client / OS"] --> DNS["DNS Interceptor\n:5353 / :53"]
    DNS --> Engine["Threat Engine (<10ms)\nTrie · Bloom · DGA · SHA-256"]
    Engine -->|Sev 8–10| Block["Auto-Block\nNXDOMAIN"]
    Engine -->|Sev 4–7| Prompt["User Prompt"]
    Engine -->|Sev 1–3| Proxy["QuantumShield Proxy (:8443)\nX25519 + ML-KEM-768"]
    Proxy -->|Hybrid TLS| Backend["Protected Services"]
    Proxy -.->|Telemetry| API["REST API (:8080)"]
    Scan["CBOM Scanner\nCycloneDX 1.7"] -.-> API
    API --- DB[("Postgres 16\n& Redis 7")]
    API --- UI["Trust Center (:3001)"]
```

</details>

<br/>

<img src=".github/assets/divider.svg" width="100%" alt="" />

<h2 id="technical-capabilities">Technical Capabilities</h2>

<table>
  <tr>
    <td width="54%" valign="top">
      <h3>QuantumShield Cryptographic Matrix</h3>
      <table>
        <thead>
          <tr>
            <th align="left">Capability</th>
            <th align="left">Standard / Details</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><b>Key Encapsulation</b></td>
            <td><code>ML-KEM-512 / 768 / 1024</code> · Hybrid <code>X25519 + ML-KEM-768</code></td>
          </tr>
          <tr>
            <td><b>Digital Signatures</b></td>
            <td><code>ML-DSA-44 / 65 / 87</code> via <code>cloudflare/circl</code></td>
          </tr>
          <tr>
            <td><b>Stateful Code Sign</b></td>
            <td><code>LMS_SHA256_M32_H5</code> / <code>LMOTS_SHA256_N32_W4</code> (RFC 8554)</td>
          </tr>
          <tr>
            <td><b>Hybrid X.509 CA</b></td>
            <td>ECDSA P-256 + ML-DSA-87 / LMS · OID <code>1.3.6.1.4.1.58888.1</code></td>
          </tr>
          <tr>
            <td><b>CBOM Scanner</b></td>
            <td>CycloneDX <code>1.7</code> · Code, manifests &amp; live TLS probing</td>
          </tr>
          <tr>
            <td><b>Agile Proxy</b></td>
            <td><code>X25519MLKEM768</code>, <code>X25519</code>, <code>P256</code> · YAML-driven</td>
          </tr>
          <tr>
            <td><b>Native Prototype</b></td>
            <td>Swift / Metal compute shaders (<code>proxy-swift/</code>)</td>
          </tr>
        </tbody>
      </table>
    </td>
    <td width="46%" valign="top">
      <h3>Terminator Sec Latency Tiers</h3>
      <table>
        <thead>
          <tr>
            <th align="center">Tier</th>
            <th align="left">Method</th>
            <th align="right">Latency</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td align="center"><b>1</b></td>
            <td>Radix Trie + Bloom Filter</td>
            <td align="right"><code>&lt; 0.1 ms</code></td>
          </tr>
          <tr>
            <td align="center"><b>2</b></td>
            <td>Heuristic DGA / Entropy</td>
            <td align="right"><code>~0.01 ms</code></td>
          </tr>
          <tr>
            <td align="center"><b>3</b></td>
            <td>SHA-256 Hash Signatures</td>
            <td align="right"><code>&lt; 0.01 ms</code></td>
          </tr>
        </tbody>
      </table>
      <p><b>Decision Bands</b></p>
      <ul>
        <li><b>Severity 8–10</b> → Auto-block (<code>NXDOMAIN</code> / TCP drop)</li>
        <li><b>Severity 4–7</b> → Desktop prompt (Allow / Block / Trust)</li>
        <li><b>Severity 1–3</b> → Allow + local JSONL audit log</li>
      </ul>
      <p><sub><b>IPC:</b> Unix Domain Socket (macOS/Linux) · TCP loopback (Windows) · Swift ML scorer in <code>agent-swift/</code></sub></p>
    </td>
  </tr>
</table>

<br/>

<img src=".github/assets/divider.svg" width="100%" alt="" />

<h2 id="quick-start">Quick Start</h2>

```bash
git clone https://github.com/abhinav37-git/security_quantumera.git
cd security_quantumera
```

<details open>
  <summary><b>01 · QuantumShield Stack</b> &nbsp;<sub>(Docker Compose v2 · Dashboard on <code>:3001</code>)</sub></summary>

<br/>

```bash
cd projects/quantum_pqc
docker compose up -d --build
```

| Service | Address | Description |
| :--- | :--- | :--- |
| **Trust Center Dashboard** | `http://localhost:3001` | Next.js 16 PQC control plane |
| **REST API Gateway** | `http://localhost:8080` | Scans, Hybrid CA, LMS signing &amp; telemetry |
| **Hybrid TLS Proxy** | `https://localhost:8443` | `X25519 + ML-KEM-768` reverse proxy |
| **PostgreSQL / Redis** | `localhost:5432` · `localhost:6379` | Storage ledger &amp; state cache |

```bash
# PQC primitive tests (ML-KEM, ML-DSA, LMS, Hybrid)
go test -v ./shared/crypto/...

# Python CBOM scanner tests
python3 -m unittest discover -s apps/scan

# E2E verification against running API gateway
go run scratch/verify_ca.go
go run scratch/verify_sign.go
```

</details>

<details>
  <summary><b>02 · Terminator Sec Agent &amp; Dashboard</b> &nbsp;<sub>(Go 1.25+ · Node 20+ · Dashboard on <code>:3000</code>)</sub></summary>

<br/>

```bash
cd projects/terminator_sec

# Run threat engine tests & latency benchmarks
go test -v -bench=. ./pkg/engine/...

# Build portable binaries
go build -o bin/terminator-agent ./cmd/terminator-agent
go build -o bin/terminator-cli ./cmd/terminator-cli
go build -o bin/terminator-server ./cmd/terminator-server

# Classify domains & start services
./bin/terminator-cli test-domain emotet-c2.net
./bin/terminator-cli test-domain google.com
./bin/terminator-agent -dns-port 5353
./bin/terminator-server -port 8080
```

> <sub><b>Note:</b> <code>make build-macos</code> and <code>make build</code> invoke <code>/usr/local/go/bin/go</code> and cross-compile Windows amd64 binaries. Use the <code>go build</code> commands above if Go is installed elsewhere.</sub>

```bash
# Start React + Vite SOC dashboard (http://localhost:3000, proxies /api and /ws to :8080)
cd apps/dashboard
npm install
npm run dev
```

</details>

<details>
  <summary><b>03 · Velith Portfolio Showcase</b> &nbsp;<sub>(Zero build step · Local or Vercel)</sub></summary>

<br/>

```bash
cd portfolio
python3 -m http.server 8080
# Open http://localhost:8080 or visit https://velithsoftware.vercel.app
```

</details>

<details>
  <summary><b>04 · QuantumShield REST API Reference</b> &nbsp;<sub>(13 verified routes)</sub></summary>

<br/>

| Method | Endpoint | Purpose |
| :---: | :--- | :--- |
| `POST` | `/api/scan` | Trigger directory CBOM scan (`{"path": "..."}`) |
| `POST` | `/api/scan/endpoint` | Probe TLS endpoint (`{"host": "...", "port": 443}`) |
| `GET` | `/api/scans` | List all scan jobs |
| `GET` | `/api/scan/{id}` | Retrieve findings and CBOM components |
| `GET` | `/api/scan/{id}/cbom` | Export CycloneDX `1.7` CBOM JSON |
| `GET` | `/api/certs` | List scanned endpoint certificates |
| `GET`/`POST` | `/api/proxy/telemetry` | Query or record hybrid TLS handshake telemetry |
| `GET` | `/api/ca/root-keys` | Fetch ECDSA, ML-DSA-87, and LMS CA public keys |
| `POST` | `/api/ca/issue` | Issue hybrid X.509 certificate |
| `GET` | `/api/ca/certs` | List CA-issued certificates |
| `POST` | `/api/sign` | Sign firmware/artifact payload with stateful LMS |
| `POST` | `/api/verify` | Verify LMS signature |
| `GET` | `/api/signatures` | Audit signed artifact ledger |

</details>

<details>
  <summary><b>05 · Repository Structure</b></summary>

<br/>

```text
security_quantumera/
├── .github/
│   ├── assets/                      # Light/dark SVG hero, KPI strip, diagram & divider
│   └── ISSUE_TEMPLATE/              # Bug report & feature request templates
├── portfolio/                       # 3D interactive showcase (velithsoftware.vercel.app)
│   ├── api/                         # Serverless contact handlers (JS & PHP)
│   ├── assets/velith-node.glb       # 3D scene asset
│   └── index.html · styles.css · app.js · scene.js · site.js
├── projects/
│   ├── quantum_pqc/                 # QuantumShield PQC Migration Platform
│   │   ├── apps/api/                # Go REST API, CA engine & PostgreSQL schema
│   │   ├── apps/proxy/              # Go crypto-agile hybrid reverse proxy
│   │   ├── apps/scan/               # Python CBOM scanner, rules & advisories
│   │   ├── docker/                  # Dockerfiles (api, proxy, web)
│   │   ├── proxy-swift/             # Swift + Metal compute prototype
│   │   ├── scratch/                 # E2E verification scripts (CA & LMS)
│   │   ├── shared/crypto/           # ML-KEM, ML-DSA, LMS & hybrid Go wrappers
│   │   ├── web/                     # Next.js 16 Trust Center dashboard
│   │   └── docker-compose.yml       # Full multi-service stack
│   └── terminator_sec/              # Terminator Sec Zero-Trust Endpoint Agent
│       ├── agent-swift/             # Native macOS Swift agent & ML scorer
│       ├── apps/dashboard/          # React + Vite SOC admin dashboard
│       ├── cmd/                     # terminator-agent, terminator-cli, terminator-server
│       ├── pkg/                     # engine, interceptor, monitor, ipc, audit, platform, telemetry
│       ├── scripts/                 # macOS & Windows packaging scripts
│       └── Makefile                 # Cross-platform build, test & run targets
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

</details>

<br/>

<img src=".github/assets/divider.svg" width="100%" alt="" />

<h2 id="community--governance">Community &amp; Governance</h2>

<table>
  <tr>
    <td width="33%" valign="top">
      <h4>Contributing</h4>
      <p><sub>Add PQC schemes (Falcon, SPHINCS+), optimize lattice math with SIMD/Metal, tune DGA heuristics, or expand CBOM rules.</sub></p>
      <a href="CONTRIBUTING.md"><b>Read Contributing Guide →</b></a>
    </td>
    <td width="33%" valign="top">
      <h4>Security Disclosure</h4>
      <p><sub>Do not report cryptographic or interception vulnerabilities publicly. Use GitHub's Private Vulnerability Reporting tab.</sub></p>
      <a href="CONTRIBUTING.md#-security-vulnerability-reporting"><b>Security Policy →</b></a>
    </td>
    <td width="33%" valign="top">
      <h4>License</h4>
      <p><sub>Open-source under the MIT License—free for personal, research, educational, and commercial deployments.</sub></p>
      <a href="LICENSE"><b>View MIT License →</b></a>
    </td>
  </tr>
</table>

<br/>

<div align="center">
  <sub>Built for a post-quantum future · <a href="https://velithsoftware.vercel.app">velithsoftware.vercel.app</a> · <a href="https://github.com/abhinav37-git/security_quantumera/issues">Issues</a> · <a href="https://github.com/abhinav37-git/security_quantumera/discussions">Discussions</a></sub>
</div>
