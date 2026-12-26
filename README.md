# Security in Quantum Era

Open-source monorepo containing a post-quantum cryptography (PQC) migration platform, a low-latency endpoint security agent, and an interactive demo showcase.

- **Live demo:** https://abhinavdwivedi.pro/demo
- **License:** [MIT](LICENSE)

---

## What's Inside

| Directory | Purpose | Stack | Docs |
| :--- | :--- | :--- | :--- |
| [`projects/quantum_pqc`](./projects/quantum_pqc) | **QuantumShield** — PQC migration toolkit (hybrid TLS proxy, CycloneDX 1.7 CBOM scanner, hybrid CA, stateful LMS code signer, web UI) | Go 1.24, Python 3.12, Next.js 16, PostgreSQL 16, Redis 7, Swift | [README](./projects/quantum_pqc/README.md) |
| [`projects/terminator_sec`](./projects/terminator_sec) | **Terminator Sec** — Sub-10ms endpoint agent (DNS proxy, Radix Trie/Bloom filter engine, DGA scorer, CLI, admin dashboard) | Go 1.25, React 18, Vite 5, Tailwind, Swift | [README](./projects/terminator_sec/README.md) |
| [`portfolio`](./portfolio) | Interactive web showcase and 3D architecture demo | HTML, CSS, JavaScript, Three.js | [README](./portfolio/README.md) |

Each project runs independently. Together they model a layered defense path:

```text
Endpoint (Terminator Sec)
  DNS query -> Trie/Bloom + DGA + SHA-256 (<10ms) -> Block / Prompt / Allow
                                                                     |
Gateway (QuantumShield)                                              v
  Hybrid TLS proxy (X25519 + ML-KEM-768, :8443) -> Protected backend services
  REST API (:8080) <-> CBOM scanner (CycloneDX 1.7), Hybrid CA, LMS signer, Trust Center (:3001)
```

---

## Quick Start

```bash
git clone https://github.com/abhinav37-git/security_quantumera.git
cd security_quantumera
```

### QuantumShield (`projects/quantum_pqc`)

Requires Docker with Compose v2 (Go 1.24+ and Python 3.12+ optional for local tests).

```bash
cd projects/quantum_pqc
docker compose up -d --build
```

Ports:
- Dashboard (Next.js): `http://localhost:3001`
- REST API: `http://localhost:8080`
- Hybrid TLS proxy: `https://localhost:8443`
- PostgreSQL / Redis: `localhost:5432` / `localhost:6379`

Tests and E2E checks:

```bash
go test -v ./shared/crypto/...
python3 -m unittest discover -s apps/scan

# Run against a live API gateway on :8080
go run scratch/verify_ca.go
go run scratch/verify_sign.go
```

### Terminator Sec (`projects/terminator_sec`)

Requires Go 1.25+ and Node.js 20+.

```bash
cd projects/terminator_sec

# Tests and benchmarks
go test -v -bench=. ./pkg/engine/...

# Build binaries (agent, cli, server)
go build -o bin/terminator-agent ./cmd/terminator-agent
go build -o bin/terminator-cli ./cmd/terminator-cli
go build -o bin/terminator-server ./cmd/terminator-server

# Try domain scoring
./bin/terminator-cli test-domain emotet-c2.net
./bin/terminator-cli test-domain google.com

# Run agent and admin server
./bin/terminator-agent -dns-port 5353
./bin/terminator-server -port 8080
```

> `Makefile` targets (`make build`, `make build-macos`) hardcode `/usr/local/go/bin/go` and cross-compile Windows amd64 binaries. Use the `go build` commands above if Go is installed elsewhere.

Dashboard (proxies `/api` and `/ws` to `http://localhost:8080`):

```bash
cd apps/dashboard
npm install
npm run dev
# Open http://localhost:3000
```

### Portfolio Showcase (`portfolio`)

```bash
cd portfolio
python3 -m http.server 8080
# Open http://localhost:8080 (live: https://abhinavdwivedi.pro/demo)
```

---

## Where to Start Reading Code

**QuantumShield**
- `projects/quantum_pqc/shared/crypto/` — `ML-KEM` (`512/768/1024`), `ML-DSA` (`44/65/87`), hybrid `X25519 + ML-KEM-768`, and stateful `LMS` wrappers
- `projects/quantum_pqc/apps/api/main.go` — REST API, hybrid X.509 CA (OID `1.3.6.1.4.1.58888.1`), and LMS signing
- `projects/quantum_pqc/apps/proxy/main.go` — crypto-agile reverse proxy (`X25519MLKEM768`, `X25519`, `P256`)
- `projects/quantum_pqc/apps/scan/scanner.py` — source, dependency manifest, and TLS endpoint CBOM scanner
- `projects/quantum_pqc/web/` — Next.js Trust Center UI

**Terminator Sec**
- `projects/terminator_sec/pkg/engine/analyzer.go` — 3-tier threat scoring pipeline (Radix Trie/Bloom `<0.1ms`, DGA `~0.01ms`, SHA-256 `<0.01ms`)
- `projects/terminator_sec/pkg/interceptor/` — UDP/TCP/DoH DNS proxy
- `projects/terminator_sec/cmd/` — `terminator-agent`, `terminator-cli`, and `terminator-server` entry points
- `projects/terminator_sec/apps/dashboard/` — React + Vite SOC dashboard

Decision thresholds in Terminator Sec: severity `8–10` auto-blocks (`NXDOMAIN` / drop), `4–7` prompts the user, `1–3` allows with local JSONL audit logging.

---

## QuantumShield API Endpoints

Base URL: `http://localhost:8080`

| Method | Path | Description |
| :--- | :--- | :--- |
| `POST` | `/api/scan` | Scan a directory path for crypto findings |
| `POST` | `/api/scan/endpoint` | Probe a live TLS endpoint |
| `GET` | `/api/scans` | List scan jobs |
| `GET` | `/api/scan/{id}` | Get scan findings and components |
| `GET` | `/api/scan/{id}/cbom` | Export CycloneDX 1.7 CBOM JSON |
| `GET` | `/api/certs` | List scanned endpoint certificates |
| `GET`, `POST` | `/api/proxy/telemetry` | Read or record hybrid TLS handshake telemetry |
| `GET` | `/api/ca/root-keys` | Get ECDSA, ML-DSA-87, and LMS CA public keys |
| `POST` | `/api/ca/issue` | Issue a hybrid X.509 certificate |
| `GET` | `/api/ca/certs` | List CA-issued certificates |
| `POST` | `/api/sign` | Sign a payload with stateful LMS |
| `POST` | `/api/verify` | Verify an LMS signature |
| `GET` | `/api/signatures` | List signed artifacts |

---

## Contributing & Security

- Branching workflow, coding guidelines, and PR checklist: [CONTRIBUTING.md](CONTRIBUTING.md)
- Report security issues privately (not via public issues): see [CONTRIBUTING.md](CONTRIBUTING.md#-security-vulnerability-reporting)
- License: [MIT](LICENSE)
