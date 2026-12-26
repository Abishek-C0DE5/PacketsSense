<p align="center">
  <img src="frontend/assets/packetsense-logo.png" alt="PacketSense Logo" height="64" />
</p>

<h3 align="center">Real-Time, Explainable Network Intrusion Detection &amp; Prevention System (IDPS)</h3>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.11+-23447F?style=flat-square" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/Desktop-Rust%20%2B%20Tauri%20v2-171B25?style=flat-square" alt="Rust + Tauri v2" />
  <img src="https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-23447F?style=flat-square" alt="Windows | Linux" />
  <img src="https://img.shields.io/badge/Tests-771%2B%20Passing-0F766E?style=flat-square" alt="Tests Passing" />
  <img src="https://img.shields.io/badge/License-MIT-475569?style=flat-square" alt="MIT License" />
</p>

---

**PacketSense** is a lightweight, self-hosted **Intrusion Detection and Prevention System (IDPS)** that runs locally on Windows or Linux. It captures live packets directly off your network interface, detects attacks in real time using **8 stateful rules + an optional ML flow anomaly classifier**, translates every alert into **plain English with MITRE ATT&CK mapping**, and automatically blocks confirmed attackers using your **real operating system firewall** (`Windows Defender Firewall` or `Linux iptables/ip6tables`).

Everything — packet capture, detection, explanation, firewall enforcement, persistence, and the web/desktop UI — runs **100% locally** with zero cloud fees, zero external CDNs, and zero simulated traffic.

---

## The Problem PacketSense Solves

Most existing network security tools force users to choose between **visibility**, **simplicity**, and **active protection**:

| Tool | Live Packet Inspection | Automatic OS Blocking | Plain-English Explanations | Setup &amp; Usability | Cost &amp; Privacy |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **PacketSense** | **Real-time** | **Built-in (`netsh` / `iptables`)** | **Yes + MITRE ATT&CK** | **< 2 min (Desktop App / Web UI)** | **Free · 100% Local** |
| **Wireshark** | Manual | View-only (no blocking) | Raw hex &amp; packet frames | Expert UI | Free · Local |
| **Snort / Suricata** | Real-time | Requires complex inline setup | Cryptic CLI alert logs | Hours of CLI config | Free · Local |
| **Basic OS Firewall** | No | Static manual rules only | None | Built-in | Free · Local |
| **Enterprise SIEM** | Agent logs | Paid add-on | Requires SOC analyst | Days + server cluster | Expensive · Cloud |

PacketSense bridges this gap for **developers, students, homelabs, and small offices** who need real network intrusion detection and automated blocking without enterprise complexity.

---

## Key Features

### 1. Live Packet Capture & Protocol Decoding
- Real Layer-2/Layer-3 packet sniffing via **Scapy + Npcap** (Windows) or **libpcap** (Linux) on active Wi-Fi/Ethernet interfaces.
- Decodes **IPv4, IPv6, TCP, UDP, ICMP/ICMPv6, ARP, DNS, and plaintext HTTP** (`detection/parsers/packet_decoder.py`) while stripping Ethernet padding noise.
- Honest preflight checks — reports missing drivers/privileges cleanly instead of fabricating fake traffic.

### 2. Hybrid Detection Engine (8 Stateful Rules + Optional ML Classifier)
Every rule is toggleable and hot-reloadable at runtime without restarting the engine:

| Rule ID | Attack Type | Protocol | Detection Logic | MITRE ATT&CK |
| :--- | :--- | :--- | :--- | :--- |
| `SYN_FLOOD_001` | SYN Flood | TCP | Pure `SYN` burst per source IP exceeding sliding-window threshold | Impact · `T1499` |
| `PORT_SCAN_001` | Port Scan | TCP / UDP | Distinct destination ports probed within sliding window (ignores ACK/SYN-ACK replies) | Reconnaissance · `T1595` |
| `SQL_INJECTION_001` | SQL Injection | TCP (HTTP) | Raw &amp; URL-decoded SQLi payload inspection on plaintext HTTP (ignores binary TLS) | Initial Access · `T1190` |
| `BRUTE_FORCE_001` | Brute Force | TCP (SSH/HTTP/FTP) | Repeated new connection attempts (`SYN`) targeting authentication ports | Credential Access · `T1110` |
| `ARP_SPOOF_001` | ARP Spoofing | ARP | Detects conflicting MAC addresses claiming the same LAN IP | Credential Access · `T1557` |
| `ICMP_FLOOD_001` | ICMP Flood | ICMP / ICMPv6 | High-rate Echo Request floods and Smurf broadcast amplification | Impact · `T1498` |
| `SLOW_HTTP_001` | Slow HTTP | TCP (HTTP) | Slowloris-style incomplete HTTP connections held past timeout (ignores TLS) | Impact · `T1499` |
| `DNS_TUNNEL_001` | DNS Tunneling | UDP (DNS) | Long DNS labels, elevated TXT/NULL query rate, and high Shannon entropy | Command &amp; Control · `T1071.004` |
| `ML_ANOMALY_001` | ML Flow Anomaly | TCP / UDP / ICMP | Optional 14-feature live flow ensemble trained on **NSL-KDD + UNSW-NB15** | Discovery · `T1046` |

### 3. Plain-English Explainability & Evidence
- Deterministic `ExplainabilityEngine` converts every alert into a concise plain-English summary, structured packet evidence, confidence score, MITRE ATT&CK mapping, and recommended remediation action.

### 4. Real Cross-Platform OS Firewall Blocking & Anti-Lockout Safety
- **Windows:** Creates/removes real inbound rules via `netsh advfirewall` (`PacketSense-block-<IP>`).
- **Linux:** Inserts/removes real kernel rules via `iptables` / `ip6tables` (`INPUT -s <IP> -j DROP`).
- **Auto-Expiry & Startup Restore:** Background `ExpiryThread` removes expired blocks every 5s; unexpired database blocks are automatically re-applied on startup.
- **Anti-Lockout Safety Guards:** Refuses to auto-block `127.0.0.1`, your own host interface IPs, RFC1918/LAN router subnets (`192.168.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`), and **Whitelisted** IPs (`O(1)` lookup).

### 5. Native Windows Desktop App (Rust + Tauri v2) & Minimal Web UI
- **Desktop App (`desktop/`):** Native **Rust + Tauri v2** Windows executable &amp; NSIS installer (~25 MB) with embedded UAC Administrator manifest (`requireAdministrator`), silent bundled backend sidecar, and Windows System Tray background protection.
- **Web Dashboard (`frontend/`):** Minimal, responsive Light/Dark UI matching the PacketSense royal-navy brand, featuring live Socket.IO traffic charts, Threats explorer, Blocked IPs countdowns, Whitelist, live Rules toggles, Analytics, Incident Timeline, LAN device discovery, Audit Logs, ZIP backup/restore, and formula-safe JSON/CSV/Markdown exports.

### 6. Built-In Application Self-Defense
- **Authentication &amp; Access Control:** Salted password hashes, auto-generated 48-byte persisted JWT secret, server-side logout token revocation (JTI blocklist), optional **TOTP MFA**, authenticated Socket.IO handshake, and **4 RBAC roles** (`admin`, `analyst`, `hunter`, `viewer`).
- **Hardening:** Per-IP brute-force rate limiting (`20 req/60s` on `/api/v1/auth/*`, `120 req/60s` on `/api/*`), strict `ipaddress` validation + `shell=False` subprocess execution (zero command injection), SQLAlchemy parameterized queries, strict offline CSP, `X-Frame-Options: DENY`, `nosniff`, and JSON field-length caps.

---

## System Architecture

```mermaid
flowchart TD
    NET["Live Network Interface (Wi-Fi / Ethernet)"] --> CAP

    subgraph L1["1. Capture & Decode Layer"]
        CAP["Packet Sniffer (Scapy + Npcap / libpcap)"] --> DEC["Packet Decoder (IPv4/IPv6, TCP, UDP, ICMP, ARP, DNS, HTTP)"]
    end

    DEC --> ENG

    subgraph L2["2. Hybrid Detection & Explainability"]
        ENG["Detection Engine (8 Stateful Rules + Optional ML Flow Classifier)"] --> EXP["Explainability Engine (Plain-English Summary + MITRE ATT&CK)"]
    end

    EXP --> PREV
    EXP --> DB
    EXP --> WS

    subgraph L3["3. OS Prevention & Local Persistence"]
        PREV["Prevention Engine (Whitelist + Private/Own-IP Guards + Auto-Expiry)"] --> FW["OS Firewall (Windows netsh / Linux iptables)"]
        DB[("SQLite WAL Database (Events, Blocks, Whitelist, Users, Logs)")]
    end

    subgraph L4["4. Backend API & Desktop Shell"]
        API["Flask REST API (/api/v1/* + JWT + RBAC + Rate Limiter)"]
        WS["Authenticated Socket.IO Live Stream"]
    end

    DB <--> API
    PREV <--> API
    CAP <--> API

    API <--> UI["Minimal Web Dashboard & Rust Tauri v2 Desktop App"]
    WS --> UI
```

---

## Tech Stack

| Layer | Technologies |
| :--- | :--- |
| **Backend &amp; API** | Python 3.11+, Flask 3.1, Flask-SocketIO, Flask-CORS, psutil, PyYAML, python-dotenv |
| **Capture &amp; Firewall** | Scapy 2.7, Npcap (Windows) / libpcap (Linux), Windows `netsh advfirewall`, Linux `iptables` / `ip6tables` |
| **Machine Learning (Optional)** | scikit-learn (`HistGradientBoosting`, `RandomForest`, `ExtraTrees`), NumPy, pandas, joblib (trained on NSL-KDD + UNSW-NB15) |
| **Security &amp; Auth** | PyJWT, PyOTP (TOTP MFA), Werkzeug password hashing, custom sliding-window rate limiter &amp; CSP middleware |
| **Database** | SQLite (WAL mode + Foreign Keys) via SQLAlchemy 2.0 |
| **Frontend** | Vanilla HTML5, CSS3 Design Tokens, ES6 JavaScript, locally vendored Chart.js &amp; Socket.IO Client |
| **Desktop App** | Rust (2021 edition), Tauri v2, Windows WebView2, NSIS Installer, PyInstaller sidecar |
| **Testing &amp; DevOps** | Pytest, Hypothesis (property-based testing), Docker, Docker Compose, Nginx, GitHub Actions (CI + CodeQL) |

---

## Project Structure

```text
PacketsSense/
├── backend/              # Flask REST API, Socket.IO, services, repositories, middleware, paths
│   ├── api/              # App factory & dependency injection registry
│   ├── middleware/       # JWT/API-key auth, RBAC, rate limiter, CSP & input validation
│   ├── models/           # Trained ML detector artifact & benchmark reports
│   ├── repositories/     # SQLAlchemy persistence repositories
│   ├── routes/           # Modular /api/v1/* Flask blueprints
│   └── services/         # Detection, Prevention, Firewall, Explainability, Auth, Stats, Export
├── detection/            # Live packet capture, decoding, rules & ML flow features
│   ├── capture/          # Scapy sniffer with Npcap/libpcap preflight checks
│   ├── ml/               # 14-feature LiveFlowTracker shared across datasets & live packets
│   ├── parsers/          # Normalized Packet dataclass & Scapy decoder
│   └── rules/            # 8 stateful attack rules + MLAnomalyRule (ML_ANOMALY_001)
├── database/             # SQLAlchemy schema & database initialization
├── frontend/             # Offline-ready minimal Light/Dark web UI & brand logo assets
├── desktop/              # Rust + Tauri v2 Windows desktop app (tray, UAC manifest, NSIS)
├── config/               # Live-reloadable runtime thresholds & rule toggles (config.yaml)
├── deploy/               # Reverse-proxy configuration (nginx/)
├── docs/                 # API, Architecture, Database, Install, Deployment, Troubleshooting
├── scripts/              # OS installers, backup, attack test scripts, ML training pipeline
├── tests/                # 771+ unit, integration, and Hypothesis property-based tests
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── UNDERSTAND.md         # Plain-English technical deep-dive & honest Q&A handbook
```

---

## Quick Start

### Prerequisites
- **Packet Capture Driver:** [Npcap](https://npcap.com/) on Windows (check *"WinPcap API-compatible Mode"*), or `libpcap` on Linux.
- **Privileges:** Run as **Administrator** on Windows (for `netsh advfirewall` + Npcap) or with `sudo` / `CAP_NET_RAW,CAP_NET_ADMIN` on Linux.

### Option A — Run From Source (Windows / Linux)

```bash
# 1. Clone the repository
git clone https://github.com/Abishek-C0DE5/PacketsSense.git
cd PacketsSense

# 2. Create a virtual environment and install dependencies
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt

# 3. Configure environment & initialize SQLite database
cp .env.example .env
python -c "from database.init_db import initialize_db; initialize_db()"

# 4. Launch PacketSense (run terminal as Administrator on Windows or sudo on Linux)
python backend/main.py
```

Open **http://localhost:5000** and sign in with the default seeded admin account:
- **Username:** `admin`
- **Password:** `Admin@NetGuard1` *(change or create a new admin user via `POST /api/v1/auth/users` before exposing beyond localhost)*

### Option B — Train the Optional ML Anomaly Model (NSL-KDD + UNSW-NB15)

Place `KDDTrain+.txt`, `KDDTest+.txt`, `UNSW_NB15_training-set.csv`, and `UNSW_NB15_testing-set.csv` inside `datasets/` and run:

```bash
python scripts/train_ml_models.py
```

This runs 3 leak-free benchmark tracks (with automatic duplicate-file SHA-256 leakage detection), writes `backend/models/ml_benchmark_report.json`, and exports the unified 14-feature live model (`8.14 MB`) to `backend/models/packetsense_ml_detector.joblib`, which `MLAnomalyRule` loads automatically on startup.

#### Verified Leak-Free ML Benchmark Results (`backend/models/ml_benchmark_report.json`)

| Track | Evaluation Split | Features | Accuracy | Precision | Recall | F1 | ROC-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Track A — NSL-KDD Ensemble** | Official `KDDTest+` (zero-day, `FPR ≤ 5%`) | 41 | **84.70%** | **96.83%** | 75.59% | **84.90%** | **0.9685** |
| **Track B — UNSW-NB15 Ensemble** | Leak-guarded stratified 20% holdout | 42 | **95.92%** | **96.15%** | **97.92%** | **97.03%** | **0.9936** |
| **Track C — Live Production Model** | Combined validation (NSL-KDD + UNSW-NB15) | 14 (live) | **96.96%** | **97.77%** | **96.95%** | **97.36%** | **0.9974** |
| **Track C — Live Production Model** | Held-out UNSW-NB15 test split | 14 (live) | **95.00%** | **96.76%** | **95.86%** | **96.31%** | **0.9917** |
| **Track C — Live Production Model** | Official `KDDTest+` zero-day split | 14 (live) | **80.26%** | **96.92%** | 67.46% | **79.55%** | **0.9694** |

### Option C — Build the Native Rust Windows Desktop Installer

Requires **Rust** (`rustup`), **Visual Studio C++ Build Tools**, **Node.js**, and **PyInstaller**:

```powershell
# 1. Build standalone backend sidecar
pyinstaller --noconfirm --onefile --name "packetsense-server-x86_64-pc-windows-msvc" `
  --distpath "desktop\src-tauri\binaries" --add-data "$PWD\frontend;frontend" `
  --add-data "$PWD\config\config.yaml;config" --hidden-import "engineio.async_drivers.threading" `
  --collect-submodules "scapy.layers" backend\main.py

# 2. Build Rust Tauri v2 app & NSIS Windows installer
cd desktop
npm install
npx tauri build
# Output: desktop\src-tauri\target\release\bundle\nsis\PacketSense_1.2.0_x64-setup.exe
```

---

## REST API Overview (`/api/v1`)

| Category | Endpoints |
| :--- | :--- |
| **Health &amp; Status** | `GET /health`, `GET /status` |
| **Auth &amp; Audit** | `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/users`, `GET /audit` |
| **Capture Control** | `POST /monitor/start`, `POST /monitor/stop`, `GET /monitor/interfaces`, `GET /interfaces` |
| **Detections &amp; Evidence** | `GET /detections`, `GET /detections/<event_id>`, `POST /detect`, `GET /evidence/<event_id>`, `GET /timeline/<event_id>` |
| **Prevention &amp; Whitelist** | `POST /block`, `POST /unblock`, `GET /blocked`, `GET /whitelist`, `POST /whitelist`, `DELETE /whitelist/<ip>` |
| **Analytics &amp; Export** | `GET /dashboard`, `GET /dashboard/live`, `GET /statistics`, `GET /statistics/rules`, `GET /analytics`, `GET /export` |
| **LAN, Logs &amp; Settings** | `GET /lan-devices`, `POST /lan-devices/refresh`, `GET /logs`, `GET /settings`, `PUT /settings`, `GET /settings/backup`, `POST /settings/restore`, `POST /reset-data` |

---

## Scope & Honest Limitations

PacketSense is engineered as a **host and small-office/gateway IDPS**:
- **Switched Network Visibility:** On standard Wi-Fi/Ethernet, a host only observes traffic to/from itself plus LAN broadcasts (such as ARP). To monitor an entire LAN segment, deploy PacketSense on a Linux router/gateway or switch SPAN/mirror port.
- **Encrypted Payloads:** Payload-matching rules (`SQL_INJECTION_001`) only inspect plaintext HTTP. Transport and behavioral rules (`SYN_FLOOD`, `PORT_SCAN`, `BRUTE_FORCE`, `ARP_SPOOF`, `ICMP_FLOOD`, `SLOW_HTTP`, `DNS_TUNNEL`, `ML_ANOMALY`) operate fully on encrypted connections using packet headers, timing, and flow metadata.
- **Single-Node Storage:** Local SQLite is designed for standalone hosts and small gateways; multi-endpoint enterprise deployments require centralized PostgreSQL storage and remote sensor agents.

See [UNDERSTAND.md](UNDERSTAND.md) for a complete deep-dive on self-defense architecture, deployment patterns, and engineering trade-offs.

---

## Testing

```bash
pytest tests/ -q
```

---

## Documentation

- [Plain-English Project Guide &amp; Q&amp;A](UNDERSTAND.md)
- [Architecture Guide](docs/ARCHITECTURE.md)
- [REST API Reference](docs/API.md)
- [Installation Guide](docs/INSTALL.md)
- [Deployment Guide](docs/DEPLOYMENT.md)
- [Database Schema](docs/DATABASE.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Security Policy](SECURITY.md)

---

## License

MIT License — see [LICENSE](LICENSE).
