# PacketSense — Explainable Intrusion Detection & Prevention System

PacketSense is a self-hosted, real-time Intrusion Detection and Prevention System (IDPS) that captures live network traffic with Scapy, detects eight attack categories, attaches MITRE ATT&CK metadata and deterministic plain-English explanations to every alert, and enforces temporary OS firewall blocks (`iptables`/`ip6tables` on Linux, `netsh advfirewall` on Windows) with automatic expiry.

All detection, explanation, persistence, and dashboard serving run locally with zero external cloud or CDN dependencies.

---

## Core Capabilities

| Capability | Implementation |
|---|---|
| **Live Packet Capture** | Scapy capture on OS interfaces (`detection/capture/sniffer.py`) with normalized packet decoding (`detection/parsers/packet_decoder.py`) and honest preflight error reporting when libpcap/Npcap or privileges are missing |
| **8 Detection Rules** | `SYN_FLOOD_001`, `PORT_SCAN_001`, `SQL_INJECTION_001`, `BRUTE_FORCE_001`, `ARP_SPOOF_001`, `ICMP_FLOOD_001`, `SLOW_HTTP_001`, `DNS_TUNNEL_001` — all configurable live via `config/config.yaml` and `PUT /api/v1/settings` |
| **Explainable Alerts** | Deterministic `ExplainabilityEngine` producing plain-English incident descriptions, structured evidence, confidence scores, MITRE ATT&CK tactic/technique tags, and actionable remediation for all 8 rules |
| **Cross-Platform Prevention** | `PreventionEngine` backed by `backend/services/firewall.py` (`iptables`/`ip6tables` on Linux, `netsh advfirewall` on Windows), private/loopback/own-host safety guards, whitelist exemptions, and active-block restoration on startup |
| **Auto-Expiry** | `ExpiryThread` polls SQLite every 5 seconds to remove expired OS firewall rules and mark blocks inactive |
| **Whitelist** | Thread-safe O(1) in-memory IP set persisted in SQLite (`GET/POST /api/v1/whitelist`, `DELETE /api/v1/whitelist/<ip>`) |
| **Auth, RBAC & Hardening** | JWT access/refresh tokens with server-side logout revocation, optional TOTP MFA, 4 RBAC roles (`admin`, `analyst`, `hunter`, `viewer`), optional `X-API-Key` support, per-IP auth brute-force + API sliding-window rate limiting, strict security headers (CSP, HSTS, X-Frame-Options), and append-only audit log |
| **SOC Web Console** | Real-time Socket.IO dashboard (authenticated handshake), Threats explorer, Blocked IPs with live countdowns, Whitelist, live Detection Rules toggles, time-bucketed Analytics, Incident Timeline, System Logs, and Settings + verified ZIP backup/restore |
| **LAN Discovery & Export** | Unicast ARP-based LAN host discovery (`LanScanService`) and authenticated JSON / CSV (formula-safe) / Markdown alert export |

---

## Quick Start

### Prerequisites
- **Python 3.11+**
- **Packet capture:** `libpcap` + `sudo` / `CAP_NET_RAW` on Linux, or [Npcap](https://npcap.com/) + Administrator on Windows
- **Firewall blocking:** `iptables`/`ip6tables` + `sudo` / `CAP_NET_ADMIN` on Linux, or Administrator (`netsh advfirewall`) on Windows

### Installation & Run

```bash
# 1. Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate          # Linux / macOS
# .\.venv\Scripts\Activate.ps1     # Windows PowerShell

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure environment
cp .env.example .env
# Edit .env (set a strong SECRET_KEY before production)

# 4. Initialize SQLite database
python -c "from database.init_db import initialize_db; initialize_db()"

# 5. Start PacketSense IDPS
python backend/main.py
```

Open **http://localhost:5000** and sign in with the seeded default admin account (`admin` / `Admin@NetGuard1` — change or create a new admin user via `POST /api/v1/auth/users` before production use).

---

## Architecture

```
OS Network Interface
  └─▶ CaptureEngine (sniffer.py) ──▶ PacketDecoder ──▶ packet_queue
                                                            │
                                                            ▼
                                               DetectionEngine (8 rules + MITRE)
                                                            │ ThreatEvent
                                                            ▼
                                               PreventionEngine (iptables / netsh)
                                                            │
                                                            ▼
                                               ExplainabilityEngine (all 8 rules)
                                                            │
                                          ┌─────────────────┴─────────────────┐
                                          ▼                                   ▼
                               LoggingEngine (batch DB + logs/)      Socket.IO (JWT auth)
                                          │                                   │
                                          ▼                                   ▼
                                   SQLite (WAL + FK)                 SOC Web Console
                                          ▲
                                          │ poll 5s
                                     ExpiryThread
```

---

## Project Structure

```text
PacketsSense/
├── backend/              # Flask REST API, Socket.IO server, services, repositories, middleware
├── detection/            # Live Scapy capture engine, packet decoder, and 8 stateful attack rules
├── database/             # SQLAlchemy models, schema initialization, and local SQLite persistence
├── frontend/             # Offline-ready minimal web dashboard (HTML/CSS/JS, brand assets)
├── desktop/              # Rust + Tauri v2 native Windows desktop app & NSIS installer
├── config/               # Runtime thresholds & per-rule toggles (config.yaml)
├── deploy/               # Reverse-proxy & deployment configs (nginx/)
├── docs/                 # Architecture, API, Database, Install, Deployment & Troubleshooting guides
├── scripts/              # OS installers (install.ps1 / install.sh), setup, backup & attack test scripts
├── tests/                # Unit, integration, and property-based test suite (771 tests)
├── Dockerfile            # Container build specification
├── docker-compose.yml    # Multi-service container orchestration
└── requirements.txt      # Pinned Python dependencies
```

---

## REST API Overview (`/api/v1`)

| Group | Endpoints |
|---|---|
| **Health & Status** | `GET /health`, `GET /status` |
| **Auth & Audit** | `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/users`, `GET /audit` |
| **Monitoring** | `POST /monitor/start`, `POST /monitor/stop`, `GET /monitor/interfaces`, `GET /interfaces` |
| **Detections & Evidence** | `GET /detections`, `GET /detections/<event_id>`, `POST /detect`, `GET /evidence/<event_id>`, `GET /timeline/<event_id>` |
| **Prevention & Whitelist** | `POST /block`, `POST /unblock`, `GET /blocked`, `GET /whitelist`, `POST /whitelist`, `DELETE /whitelist/<ip>` |
| **Dashboard & Analytics** | `GET /dashboard`, `GET /dashboard/live`, `GET /statistics`, `GET /statistics/rules`, `GET /analytics`, `GET /export` |
| **LAN, Logs & Settings** | `GET /lan-devices`, `POST /lan-devices/refresh`, `GET /logs`, `GET /settings`, `PUT /settings`, `GET /settings/backup`, `POST /settings/restore`, `POST /reset-data` |

---

## Configuration (`config/config.yaml`)

Runtime thresholds, sliding windows, block duration, and per-rule enabled toggles live in `config/config.yaml`. Updates sent via `PUT /api/v1/settings` persist to `config/config.yaml` and hot-reload `DetectionEngine` and `PreventionEngine` immediately without restarting the server.

---

## Testing

```bash
pytest tests/ -q
```

---

## License

MIT License — see [LICENSE](LICENSE).
