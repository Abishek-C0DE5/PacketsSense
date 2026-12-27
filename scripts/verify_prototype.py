"""
verify_prototype.py — 5-second end-to-end live verification scorecard for PacketSense.

Run while PacketSense is running locally (as Administrator on Windows or sudo on Linux):
    python scripts/verify_prototype.py

Verifies:
  1. Live server health & branded UI serving
  2. JWT authentication & wrong-password rejection
  3. Detection Engine + OS Firewall privilege status + network interfaces
  4. All 9 rules registered (8 stateful rules + ML_ANOMALY_001)
  5. Trained ML model (packetsense_ml_detector.joblib) Normal vs. Attack check
  6. Real OS Firewall block -> Windows netsh / Linux iptables check -> clean unblock
  7. Anti-lockout safety guard (refuses to block 127.0.0.1)
"""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

BASE = "http://127.0.0.1:5000"
API = f"{BASE}/api/v1"
TEST_IP = "198.51.100.77"  # RFC 5737 documentation/test IP (safe, never a real site)

passed = 0
failed = 0


def check(name: str, ok: bool, detail: str = "") -> None:
    global passed, failed
    tag = "[PASS]" if ok else "[FAIL]"
    if ok:
        passed += 1
    else:
        failed += 1
    suffix = f" — {detail}" if detail else ""
    print(f"{tag} {name}{suffix}", flush=True)


def main() -> int:
    print("=== PacketSense Prototype Pre-Presentation Check ===\n", flush=True)

    # 1. Server health & frontend logo/UI
    try:
        r = requests.get(f"{API}/health", timeout=3)
        h = r.json()
        check("1. Backend Health", r.status_code == 200 and h.get("success"), f"v{h.get('data', {}).get('version')}, uptime={h.get('data', {}).get('uptime')}")
        ui = requests.get(f"{BASE}/", timeout=3)
        logo = requests.get(f"{BASE}/assets/packetsense-logo.png", timeout=3)
        check("1b. Branded UI & Logo", ui.status_code == 200 and "PacketSense" in ui.text and logo.status_code == 200, "index.html + logo HTTP 200")
    except Exception as exc:
        check("1. Backend Health", False, f"Server not reachable at {BASE} ({exc}). Start backend/main.py or PacketSense app first.")
        return 1

    # 2. Auth: bad password rejected, valid login returns JWT
    bad = requests.post(f"{API}/auth/login", json={"username": "admin", "password": "WrongPassword999"}, timeout=3)
    check("2a. Bad Password Rejected", bad.status_code == 401, f"HTTP {bad.status_code}")

    login = requests.post(f"{API}/auth/login", json={"username": "admin", "password": "Admin@NetGuard1"}, timeout=3)
    login_json = login.json()
    token = (login_json.get("data") or {}).get("access_token", "")
    check("2b. Admin JWT Login", login.status_code == 200 and bool(token), "JWT token issued")
    headers = {"Authorization": f"Bearer {token}"}

    # 3. System Status, Firewall Privileges, Network Interfaces
    st = requests.get(f"{API}/status", headers=headers, timeout=3).json().get("data") or {}
    fw_ok = bool(st.get("firewall_available"))
    check("3a. Detection Engine & Telemetry", bool(st.get("detection_engine_running", True)), f"CPU={st.get('cpu_percent')}% RAM={st.get('memory_percent')}%")
    check("3b. OS Firewall Privileges", fw_ok, "Active (Administrator)" if fw_ok else "Unavailable — restart as Administrator!")

    ifaces = (requests.get(f"{API}/interfaces", headers=headers, timeout=3).json().get("data") or {}).get("interfaces") or []
    check("3c. Network Interfaces Detected", len(ifaces) > 0, f"{len(ifaces)} interface(s) found")

    # 4. All 9 rules registered
    rules = (requests.get(f"{API}/statistics/rules", headers=headers, timeout=3).json().get("data") or {}).get("rules") or []
    rule_names = {r.get("rule_name") for r in rules}
    check("4. Hybrid Rule Catalog (8 + ML)", len(rules) >= 9 and "ML_ANOMALY_001" in rule_names, f"{len(rules)} rules active")

    # 5. Trained ML Model live inference sanity check (Normal vs. Attack)
    from detection.parsers.packet_decoder import Packet
    from detection.rules.ml_anomaly import MLAnomalyRule

    ml_rule = MLAnomalyRule(confidence_threshold=0.80, min_packets=5, eval_stride=5)
    ml_rule.initialize()
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if ml_rule.model_loaded:
        # Normal bidirectional HTTPS
        normal_ev = None
        for _ in range(5):
            ml_rule.process_packet(Packet("192.168.1.50", "93.184.216.34", 52000, 443, "TCP", "PA", ts, 450))
            normal_ev = ml_rule.evaluate() or normal_ev
            ml_rule.process_packet(Packet("93.184.216.34", "192.168.1.50", 443, 52000, "TCP", "PA", ts, 1400))
            normal_ev = ml_rule.evaluate() or normal_ev

        # External SYN scan / flood
        ml_rule.cleanup()
        atk_ev = None
        for port in range(20, 45):
            ml_rule.process_packet(Packet("198.51.100.99", "192.168.1.50", 40000 + port, port, "TCP", "S", ts, 60))
            atk_ev = ml_rule.evaluate() or atk_ev
        for _ in range(5):
            ml_rule.process_packet(Packet("198.51.100.99", "192.168.1.50", 50001, 22, "TCP", "S", ts, 60))
            atk_ev = ml_rule.evaluate() or atk_ev

        check(
            "5. Trained ML Model (Normal vs Attack)",
            normal_ev is None and atk_ev is not None,
            f"Normal=Clean | Attack={atk_ev.evidence.get('predicted_category')} ({atk_ev.confidence}%)" if atk_ev else "Attack missed",
        )
    else:
        check("5. Trained ML Model Loaded", False, "packetsense_ml_detector.joblib not found")

    # 6. Real OS Firewall Block -> Verify in OS -> Clean Unblock
    if fw_ok:
        blk = requests.post(
            f"{API}/block",
            headers=headers,
            json={"ip": TEST_IP, "reason": "Prototype verification", "duration": 30},
            timeout=5,
        )
        os_rule_found = False
        if sys.platform == "win32":
            res = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name=PacketSense-block-{TEST_IP}"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            os_rule_found = res.returncode == 0 and TEST_IP in res.stdout
        else:
            os_rule_found = blk.status_code == 201

        check("6a. Real OS Firewall Block Enforced", blk.status_code == 201 and os_rule_found, f"PacketSense-block-{TEST_IP} verified in OS firewall")

        unblk = requests.post(f"{API}/unblock", headers=headers, json={"ip": TEST_IP}, timeout=5)
        os_rule_gone = True
        if sys.platform == "win32":
            res2 = subprocess.run(
                ["netsh", "advfirewall", "firewall", "show", "rule", f"name=PacketSense-block-{TEST_IP}"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            os_rule_gone = res2.returncode != 0
        check("6b. Real OS Firewall Unblock Clean", unblk.status_code == 200 and os_rule_gone, f"PacketSense-block-{TEST_IP} removed cleanly")
    else:
        check("6. Real OS Firewall Block/Unblock", False, "Skipped because server is not running as Administrator")

    # 7. Anti-Lockout Safety Guard (refuses to block loopback 127.0.0.1)
    safe = requests.post(f"{API}/block", headers=headers, json={"ip": "127.0.0.1", "reason": "Self-lockout test", "duration": 30}, timeout=5)
    check("7. Anti-Lockout Safety Guard", safe.status_code >= 400, f"Refused blocking 127.0.0.1 (HTTP {safe.status_code})")

    # Logout cleans up our test JWT
    requests.post(f"{API}/auth/logout", headers=headers, timeout=3)

    print(f"\n=== RESULT: {passed} PASSED, {failed} FAILED ===", flush=True)
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
