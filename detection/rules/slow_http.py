"""
slow_http.py — Slow HTTP / Slowloris detection rule for PacketSense IDPS.

Detects Slowloris-style connection-exhaustion attacks by tracking TCP
connections to web ports that remain open without completing an HTTP request
header block (\\r\\n\\r\\n). Ignores binary TLS connections on port 443 so
normal HTTPS traffic does not trigger false positives.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Optional

from detection.parsers.packet_decoder import Packet
from detection.rules.base_rule import BaseRule, Explanation, ThreatEvent

logger = logging.getLogger("netguard.rule.slow_http")

_RECOMMENDATION = (
    "Inspect active connections on ports 80/443 for Slowloris-style clients. "
    "Consider enabling connection-rate limiting or a WAF with request timeout enforcement."
)

_DEFAULT_THRESHOLD = 10
_DEFAULT_TIMEOUT = 10
_TARGET_PORTS = {80, 443}
_LOW_DATA_BYTES = 1024


def _is_tls_record(payload: bytes) -> bool:
    """Return True if payload starts with a TLS 1.0–1.3 record header."""
    return len(payload) >= 3 and payload[0] in (0x14, 0x15, 0x16, 0x17) and payload[1] == 0x03


class SlowHttpRule(BaseRule):
    """Detects Slow HTTP / Slowloris connection-exhaustion attacks."""

    rule_name: str = "SLOW_HTTP_001"
    attack_type: str = "Slow HTTP"

    def __init__(
        self,
        threshold: Optional[int] = None,
        connection_timeout: Optional[int] = None,
    ) -> None:
        super().__init__()
        self._explicit_threshold = threshold
        self._explicit_timeout = connection_timeout
        self._connections: dict[tuple, dict] = {}
        self._pending: list[ThreatEvent] = []
        self._last_check: float = 0.0
        self._threshold: int = threshold if threshold is not None else _DEFAULT_THRESHOLD
        self._timeout: int = connection_timeout if connection_timeout is not None else _DEFAULT_TIMEOUT

    def initialize(self) -> None:
        """Reset all state and load configured thresholds."""
        self._connections.clear()
        self._pending.clear()
        self._last_check = 0.0

        self._threshold = self._explicit_threshold if self._explicit_threshold is not None else _DEFAULT_THRESHOLD
        self._timeout = self._explicit_timeout if self._explicit_timeout is not None else _DEFAULT_TIMEOUT

        if self._explicit_threshold is None or self._explicit_timeout is None:
            try:
                from backend.api.dependencies import get_config
                cfg = get_config()
                if cfg is not None:
                    if self._explicit_threshold is None:
                        t_val = cfg.get("slow_http_threshold")
                        if t_val is not None:
                            self._threshold = int(t_val)
                    if self._explicit_timeout is None:
                        w_val = cfg.get("slow_http_window")
                        if w_val is not None:
                            self._timeout = int(w_val)
            except Exception:  # noqa: BLE001
                pass

        logger.debug(
            "SlowHttpRule initialised (threshold=%d, timeout=%ds).",
            self._threshold,
            self._timeout,
        )

    def process_packet(self, packet: Packet) -> None:
        """Track TCP connection state for packets to ports 80/443."""
        try:
            if packet.protocol != "TCP":
                return
            if packet.dst_port not in _TARGET_PORTS:
                return

            conn_key = (packet.src_ip, packet.src_port, packet.dst_port)
            flags = (packet.flags or "").upper()
            now_mono = time.monotonic()

            if "S" in flags and "A" not in flags:
                # Ignore bare SYN handshakes to port 443 (normal browser HTTPS preconnects/HTTP2)
                if packet.dst_port == 443:
                    return
                self._connections[conn_key] = {
                    "opened_at": now_mono,
                    "last_data_at": now_mono,
                    "completed": False,
                    "bytes_seen": 0,
                }
            elif "F" in flags or "R" in flags:
                self._connections.pop(conn_key, None)
            elif packet.payload and len(packet.payload) > 0:
                # Encrypted TLS sessions cannot contain plaintext \r\n\r\n — exclude them
                if packet.dst_port == 443 and _is_tls_record(packet.payload):
                    self._connections.pop(conn_key, None)
                    return

                state = self._connections.get(conn_key)
                if state is None:
                    state = {
                        "opened_at": now_mono,
                        "last_data_at": now_mono,
                        "completed": False,
                        "bytes_seen": 0,
                    }
                    self._connections[conn_key] = state
                state["last_data_at"] = now_mono
                state["bytes_seen"] += len(packet.payload)
                if not state["completed"] and b"\r\n\r\n" in packet.payload:
                    state["completed"] = True

            if now_mono - self._last_check >= self._timeout:
                self._last_check = now_mono
                self._scan_stale(now_mono)

        except Exception:  # noqa: BLE001
            logger.debug("SlowHttpRule.process_packet: suppressed exception", exc_info=True)

    def evaluate(self) -> Optional[ThreatEvent]:
        try:
            if not self._pending:
                return None
            return self._pending.pop(0)
        except Exception:  # noqa: BLE001
            return None

    def generate_event(self) -> ThreatEvent:
        raise NotImplementedError("Use process_packet() + evaluate() instead.")

    def explain(self, event: ThreatEvent) -> Explanation:
        count = event.evidence.get("concurrent_connections", event.packet_count)
        threshold = event.evidence.get("threshold", self._threshold)
        timeout = event.evidence.get("connection_timeout_seconds", self._timeout)
        ports = event.evidence.get("target_ports", sorted(_TARGET_PORTS))
        action = "Blocked." if event.blocked else "Monitoring."

        text = (
            f"Detected {count} slow HTTP connections from {event.source_ip} on port(s) "
            f"{ports}. Each connection has been open for over {timeout}s without completing "
            f"an HTTP request (threshold: {threshold}). {action}"
        )
        if len(text) > 500:
            text = text[:497] + "..."

        return Explanation(
            attack_name=self.attack_type,
            rule_triggered=self.rule_name,
            plain_english_text=text,
            evidence=event.evidence,
            confidence_score=event.confidence,
            severity=event.severity,
            recommendation=_RECOMMENDATION,
        )

    def cleanup(self) -> None:
        self._connections.clear()
        self._pending.clear()
        self._last_check = 0.0
        logger.debug("SlowHttpRule cleaned up.")

    def _scan_stale(self, now_mono: float) -> None:
        """Scan _connections for stale incomplete low-data-rate entries and evict old ones."""
        stale_by_src: dict[str, list[tuple]] = {}
        evict_keys: list[tuple] = []

        for conn_key, state in list(self._connections.items()):
            age = now_mono - state["opened_at"]
            if state["completed"] or state["bytes_seen"] >= _LOW_DATA_BYTES:
                if age > self._timeout:
                    evict_keys.append(conn_key)
                continue
            if age > self._timeout:
                stale_by_src.setdefault(conn_key[0], []).append(conn_key)

        for key in evict_keys:
            self._connections.pop(key, None)

        for src_ip, stale_keys in stale_by_src.items():
            count = len(stale_keys)
            if count < self._threshold:
                # Evict very old abandoned single connections to prevent unbounded memory growth
                for k in stale_keys:
                    if now_mono - self._connections[k]["opened_at"] > self._timeout * 6:
                        self._connections.pop(k, None)
                continue

            if any(e.source_ip == src_ip for e in self._pending):
                continue

            dst_ports = sorted({k[2] for k in stale_keys})
            severity = "High" if count >= 2 * self._threshold else "Medium"
            confidence = min(int(round(min(count / self._threshold, 2.0) / 2.0 * 95)), 95)

            evidence = {
                "concurrent_connections": count,
                "threshold": self._threshold,
                "connection_timeout_seconds": self._timeout,
                "target_ports": dst_ports,
            }

            self._pending.append(ThreatEvent(
                event_id=str(uuid.uuid4()),
                timestamp=_utc_now(),
                attack_type=self.attack_type,
                source_ip=src_ip,
                destination_ip=None,
                source_port=None,
                destination_port=dst_ports[0] if dst_ports else None,
                protocol="TCP",
                rule_name=self.rule_name,
                severity=severity,
                confidence=confidence,
                packet_count=count,
                evidence=evidence,
            ))

            # Clear reported connections so they don't leak or re-fire forever
            for k in stale_keys:
                self._connections.pop(k, None)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
