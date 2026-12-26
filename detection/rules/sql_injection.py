"""
sql_injection.py — SQL Injection detection rule for PacketSense IDPS.

Inspects plaintext HTTP payloads (including URL-decoded query strings and bodies)
for SQL injection signatures. Skips binary TLS ciphertext on ports 443/8443 so
encrypted HTTPS traffic does not trigger false positives.
"""

from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import unquote_plus

from detection.parsers.packet_decoder import Packet
from detection.rules.base_rule import BaseRule, Explanation, ThreatEvent

logger = logging.getLogger("netguard.rule.sql_injection")

_RECOMMENDATION = "Inspect application logs and validate input sanitization on affected endpoints."

_HTTP_PORTS = {80, 443, 8080, 8443}
_TLS_PORTS = {443, 8443}
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")

_SQL_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("' OR", re.compile(r"'\s*or\b", re.IGNORECASE)),
    ("UNION SELECT", re.compile(r"\bunion\s+select\b", re.IGNORECASE)),
    ("DROP TABLE", re.compile(r"\bdrop\s+table\b", re.IGNORECASE)),
    ("--", re.compile(r"(?:'\s*--|[^\-\w]--)", re.IGNORECASE)),
    ("xp_cmdshell", re.compile(r"\bxp_cmdshell\b", re.IGNORECASE)),
]


class SqlInjectionRule(BaseRule):
    """Detects SQL injection payloads in plaintext HTTP request traffic."""

    rule_name: str = "SQL_INJECTION_001"
    attack_type: str = "SQL Injection"

    def __init__(self) -> None:
        super().__init__()
        self._seen_ips: set[str] = set()
        self._pending: list[ThreatEvent] = []

    def initialize(self) -> None:
        self._seen_ips.clear()
        self._pending.clear()
        logger.debug("SqlInjectionRule initialised.")

    def process_packet(self, packet: Packet) -> None:
        """Inspect plaintext HTTP packets for SQL injection patterns."""
        if packet.protocol != "TCP":
            return
        if packet.dst_port not in _HTTP_PORTS:
            return
        if not packet.payload:
            return

        # Skip TLS/SSL binary records (e.g. ClientHello 0x16 0x03 ... or AppData 0x17 0x03 ...)
        if _is_tls_record(packet.payload):
            return
        # On HTTPS ports, only inspect payloads that look like plaintext HTTP requests.
        if packet.dst_port in _TLS_PORTS and not _looks_like_plaintext_http(packet.payload):
            return

        try:
            payload_str = packet.payload.decode("utf-8", errors="ignore")
        except Exception:
            return

        http_method, request_url = _parse_http_request_line(payload_str)

        # Match against both raw and URL-decoded payloads so %27%20OR%20 etc. are caught
        matched_pattern = _find_sql_pattern(payload_str)
        if matched_pattern is None:
            decoded_str = unquote_plus(payload_str)
            if decoded_str != payload_str:
                matched_pattern = _find_sql_pattern(decoded_str)
        if matched_pattern is None:
            return

        src = packet.src_ip
        severity = "Critical" if src in self._seen_ips else "High"
        if len(self._seen_ips) >= 10000:
            self._seen_ips.clear()
        self._seen_ips.add(src)

        evidence = {
            "source_ip": src,
            "destination_ip": packet.dst_ip,
            "http_method": http_method,
            "request_url": request_url,
            "matched_pattern": matched_pattern,
        }

        event = ThreatEvent(
            event_id=str(uuid.uuid4()),
            timestamp=_utc_now(),
            attack_type=self.attack_type,
            source_ip=src,
            destination_ip=packet.dst_ip,
            source_port=packet.src_port,
            destination_port=packet.dst_port,
            protocol="TCP",
            rule_name=self.rule_name,
            severity=severity,
            confidence=100,
            packet_count=1,
            evidence=evidence,
        )
        self._pending.append(event)

    def evaluate(self) -> Optional[ThreatEvent]:
        if self._pending:
            return self._pending.pop(0)
        return None

    def generate_event(self) -> ThreatEvent:
        raise NotImplementedError("Use process_packet() + evaluate().")

    def explain(self, event: ThreatEvent) -> Explanation:
        pattern = event.evidence.get("matched_pattern", "unknown pattern")
        dst_ip = event.evidence.get("destination_ip", event.destination_ip or "")
        url = event.evidence.get("request_url", "")
        action = "Blocked." if event.blocked else "Monitoring."

        url_part = f" ({url})" if url and url != "UNKNOWN" else ""
        text = (
            f"Detected SQL injection pattern '{pattern}' in HTTP request "
            f"from {event.source_ip} to {dst_ip}{url_part}. {action}"
        )
        if len(text) > 500:
            text = text[:497] + "..."

        return Explanation(
            attack_name=self.attack_type,
            rule_triggered=self.rule_name,
            plain_english_text=text,
            evidence=event.evidence,
            confidence_score=100,
            severity=event.severity,
            recommendation=_RECOMMENDATION,
        )

    def cleanup(self) -> None:
        self._seen_ips.clear()
        self._pending.clear()
        logger.debug("SqlInjectionRule cleaned up.")


def _is_tls_record(payload: bytes) -> bool:
    """Return True if payload begins with a TLS record header (TLS 1.0–1.3)."""
    return len(payload) >= 3 and payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0x03


def _looks_like_plaintext_http(payload: bytes) -> bool:
    """Return True if payload starts with an ASCII HTTP method or printable ASCII text."""
    if any(payload.startswith(m) for m in _HTTP_METHODS):
        return True
    sample = payload[:64]
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127)
    return len(sample) > 0 and (printable / len(sample)) >= 0.9


def _find_sql_pattern(payload: str) -> Optional[str]:
    for name, pattern in _SQL_PATTERNS:
        if pattern.search(payload):
            return name
    return None


def _parse_http_request_line(payload: str) -> tuple[str, Optional[str]]:
    try:
        first_line = payload.split("\r\n", 1)[0].split("\n", 1)[0]
        parts = first_line.split(" ")
        if len(parts) >= 2:
            method = parts[0].upper()
            url = "".join(c for c in parts[1] if 32 <= ord(c) < 127)[:500]
            if method and url:
                return method, url
    except Exception:
        pass
    return "Unknown", None


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
