"""
test_hardening_and_fixes.py — Regression tests for real-IDPS fixes & slop removal.

Verifies:
- CaptureEngine never fabricates simulated traffic on capture failure
- PacketDecoder strips Ethernet Padding bytes
- SqlInjectionRule detects URL-encoded SQLi and ignores binary TLS records
- SlowHttpRule ignores binary TLS records and cleans up stale connections
- BruteForceRule ignores routine established TCP ACK/data packets
- PortScanRule ignores TCP ACK/SYN-ACK replies and reports UDP protocol accurately
- ExplainabilityEngine covers all 8 rules (including ICMP Flood, Slow HTTP, DNS Tunneling)
- AuthService revokes tokens on logout
- RateLimiter enforces 20 req/60s brute-force cap per client IP on /api/v1/auth/*
- LogRepository.count() respects module, date, and event filters
- ExportService neutralises CSV formula injection
- LanScanService excludes multicast, broadcast, loopback, and link-local addresses
- PUT /api/v1/settings immediately reloads DetectionEngine and updates PreventionEngine
"""

from __future__ import annotations

import queue
import time
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend.middleware.rate_limiter import RateLimiter
from backend.repositories.log_repository import LogRepository
from backend.services.auth_service import AuthService
from backend.services.config_service import ConfigurationManager
from backend.services.detection_service import DetectionEngine
from backend.services.explain_service import ExplainabilityEngine
from backend.services.export_service import ExportService
from backend.services.lan_scan_service import _is_valid_lan_host
from database.schema import Base
from detection.capture.sniffer import CaptureEngine
from detection.parsers.packet_decoder import Packet, PacketDecoder
from detection.rules.base_rule import ThreatEvent
from detection.rules.brute_force import BruteForceRule
from detection.rules.port_scan import PortScanRule
from detection.rules.slow_http import SlowHttpRule
from detection.rules.sql_injection import SqlInjectionRule


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_capture_engine_never_simulates_traffic():
    """CaptureEngine must not contain any fake-traffic simulation loop."""
    engine = CaptureEngine(queue.Queue())
    assert not hasattr(engine, "_simulation_loop")
    assert not hasattr(engine, "_sim_send_normal")


def test_packet_decoder_ignores_ethernet_padding():
    """Empty TCP SYN with Ethernet trailing zero Padding must yield payload=None."""
    from scapy.layers.inet import IP, TCP
    from scapy.layers.l2 import Ether
    from scapy.packet import Padding

    pkt = Ether() / IP(src="10.0.0.5", dst="10.0.0.1") / TCP(sport=50000, dport=80, flags="S") / Padding(b"\x00" * 18)
    decoded = PacketDecoder().decode(pkt)
    assert decoded is not None
    assert decoded.protocol == "TCP"
    assert decoded.payload is None


def test_sqli_detects_url_encoded_and_ignores_tls():
    rule = SqlInjectionRule()
    rule.initialize()

    # Binary TLS ClientHello on port 443 containing '--' bytes must NOT alert
    tls_bytes = b"\x16\x03\x01\x00\x20random--payload' OR 1=1"
    rule.process_packet(Packet("1.2.3.4", "10.0.0.1", 55000, 443, "TCP", "PA", _now_iso(), len(tls_bytes), tls_bytes))
    assert rule.evaluate() is None

    # URL-encoded SQLi on port 80 MUST alert
    encoded_http = b"GET /login?user=admin%27%20OR%201=1 HTTP/1.1\r\nHost: target\r\n\r\n"
    rule.process_packet(Packet("1.2.3.4", "10.0.0.1", 55001, 80, "TCP", "PA", _now_iso(), len(encoded_http), encoded_http))
    ev = rule.evaluate()
    assert ev is not None
    assert ev.attack_type == "SQL Injection"


def test_slow_http_ignores_tls_records():
    rule = SlowHttpRule(threshold=2, connection_timeout=0)
    rule.initialize()

    tls_data = b"\x16\x03\x03\x00\x40encrypted-handshake"
    for sport in range(40000, 40005):
        rule.process_packet(Packet("5.6.7.8", "10.0.0.1", sport, 443, "TCP", "S", _now_iso(), 60, None))
        rule.process_packet(Packet("5.6.7.8", "10.0.0.1", sport, 443, "TCP", "PA", _now_iso(), 80, tls_data))
    assert rule.evaluate() is None


def test_brute_force_ignores_routine_tcp_data_packets():
    rule = BruteForceRule(threshold=5, window_seconds=60)
    rule.initialize()

    # 20 routine established ACK/PSH-ACK HTTPS packets must NOT trigger Brute Force
    for _ in range(20):
        rule.process_packet(Packet("9.9.9.9", "10.0.0.1", 50000, 443, "TCP", "PA", _now_iso(), 500, b"\x17\x03\x03data"))
    assert rule.evaluate() is None

    # 5 TCP SYN connection attempts to SSH port 22 MUST trigger Brute Force
    for _ in range(5):
        rule.process_packet(Packet("9.9.9.9", "10.0.0.1", 50000, 22, "TCP", "S", _now_iso(), 60, None))
    ev = rule.evaluate()
    assert ev is not None
    assert ev.attack_type == "Brute Force"


def test_port_scan_ignores_ack_replies_and_reports_udp():
    rule = PortScanRule(threshold=5, window_seconds=10)
    rule.initialize()

    # Server SYN-ACK / ACK responses to 10 ephemeral client ports must NOT trigger Port Scan
    for p in range(40000, 40010):
        rule.process_packet(Packet("1.1.1.1", "10.0.0.5", 443, p, "TCP", "SA", _now_iso(), 60, None))
    assert rule.evaluate() is None

    # UDP scan across 6 ports MUST trigger with protocol == "UDP"
    for p in range(100, 106):
        rule.process_packet(Packet("2.2.2.2", "10.0.0.5", 50000, p, "UDP", None, _now_iso(), 40, None))
    ev = rule.evaluate()
    assert ev is not None
    assert ev.protocol == "UDP"


@pytest.mark.parametrize("attack_type,rule_name,evidence,expected_phrase", [
    ("ICMP Flood", "ICMP_FLOOD_001", {"icmp_packet_count": 150, "time_window_seconds": 3, "threshold": 100}, "icmp echo requests"),
    ("Slow HTTP", "SLOW_HTTP_001", {"concurrent_connections": 15, "connection_timeout_seconds": 10, "threshold": 10}, "slow http"),
    ("DNS Tunneling", "DNS_TUNNEL_001", {"triggered_indicators": ["label_length"], "max_label_length": 62}, "dns tunneling"),
])
def test_explainability_covers_all_phase_b_rules(attack_type, rule_name, evidence, expected_phrase):
    engine = ExplainabilityEngine()
    event = ThreatEvent(
        event_id="evt-1",
        timestamp=_now_iso(),
        attack_type=attack_type,
        source_ip="203.0.113.9",
        destination_ip="10.0.0.1",
        source_port=None,
        destination_port=None,
        protocol="TCP",
        rule_name=rule_name,
        severity="High",
        confidence=80,
        packet_count=10,
        evidence=evidence,
    )
    exp = engine.explain(event)
    assert expected_phrase in exp.plain_english_text.lower()
    assert "consult your security team" not in exp.recommendation.lower()


def test_auth_service_revokes_token_on_logout():
    settings_repo = MagicMock()
    settings_repo.get.return_value = "a-very-strong-random-test-secret-key-at-least-32-bytes"
    svc = AuthService(settings_repo, audit_service=None)

    token = svc._make_access_token("admin", "admin")
    payload = svc.validate_token(token)
    assert payload["sub"] == "admin"

    svc.revoke_token(token)
    with pytest.raises(ValueError, match="TOKEN_REVOKED"):
        svc.validate_token(token)


def test_rate_limiter_enforces_ip_auth_bruteforce_limit():
    from flask import Flask, jsonify

    app = Flask(__name__)
    limiter = RateLimiter()
    app.before_request(limiter.check)

    @app.post("/api/v1/auth/login")
    def fake_login():
        return jsonify({"ok": True}), 200

    with app.test_client() as client:
        for _ in range(20):
            r = client.post("/api/v1/auth/login")
            assert r.status_code == 200
        blocked = client.post("/api/v1/auth/login")
        assert blocked.status_code == 429
        assert "Retry-After" in blocked.headers


def test_log_repository_count_applies_all_filters():
    eng = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(eng)
    SessionLocal = sessionmaker(bind=eng)

    from contextlib import contextmanager

    @contextmanager
    def sf():
        s = SessionLocal()
        try:
            yield s
        finally:
            s.close()

    repo = LogRepository(sf)
    repo.insert("2026-06-01T10:00:00Z", "INFO", "MonitorService", "MONITOR_START", "started")
    repo.insert("2026-06-01T11:00:00Z", "INFO", "DetectionEngine", "SYN_FLOOD", "detected")
    repo.insert("2026-06-02T10:00:00Z", "ERROR", "DetectionEngine", "RULE_ERROR", "failed")

    assert repo.count({"module": "DetectionEngine"}) == 2
    assert repo.count({"date": "2026-06-01"}) == 2
    assert repo.count({"event": "SYN_FLOOD"}) == 1
    assert repo.count({"level": "ERROR", "module": "DetectionEngine"}) == 1


def test_export_csv_neutralises_formula_injection():
    repo = MagicMock()
    repo.get_all.return_value = [
        {
            "event_id": "1",
            "attack_type": "=CMD|' /C calc'!A0",
            "source_ip": "203.0.113.5",
            "evidence": {"key": "value"},
        }
    ]
    csv_text, _ = ExportService(repo).export_csv({})
    assert "'=CMD|" in csv_text
    assert '{"key":"value"}' in csv_text or '"{""key"":""value""}"' in csv_text


def test_lan_scan_excludes_multicast_broadcast_loopback():
    assert _is_valid_lan_host("192.168.1.42") is True
    assert _is_valid_lan_host("224.0.0.22") is False
    assert _is_valid_lan_host("239.255.255.250") is False
    assert _is_valid_lan_host("255.255.255.255") is False
    assert _is_valid_lan_host("192.168.1.255") is False
    assert _is_valid_lan_host("127.0.0.1") is False
    assert _is_valid_lan_host("169.254.1.5") is False


def test_put_settings_reloads_detection_engine_and_prevention():
    from conftest_app import make_test_app

    app, mocks = make_test_app(auth_role="admin")
    with app.test_client() as client:
        resp = client.put("/api/v1/settings", json={"syn_flood_threshold": 200, "block_duration": 300})
    assert resp.status_code == 200
    mocks["detection_engine"].reload_rules.assert_called_once()
    mocks["prevention_engine"].set_block_duration.assert_called_once_with(300)
