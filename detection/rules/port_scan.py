"""
port_scan.py — Port Scan detection rule for PacketSense IDPS.

Tracks unique destination ports contacted by each source IP within a
configurable sliding time window. Ignores TCP ACK/established reply traffic
so server responses to ephemeral client ports do not trigger false positives.
"""

from __future__ import annotations

import logging
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Optional

from detection.parsers.packet_decoder import Packet
from detection.rules.base_rule import BaseRule, Explanation, ThreatEvent

logger = logging.getLogger("netguard.rule.port_scan")

_SEVERITY_ORDER = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
_RECOMMENDATION = "Review exposed services and verify firewall rules."


class PortScanRule(BaseRule):
    """Detects TCP and UDP port reconnaissance per source IP."""

    rule_name: str = "PORT_SCAN_001"
    attack_type: str = "Port Scan"

    def __init__(
        self,
        threshold: int = 20,
        window_seconds: int = 10,
        cooldown_seconds: int = 10,
    ) -> None:
        super().__init__()
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self._flows: dict[str, _PortScanFlow] = {}
        self._cooldown: dict[str, tuple[str, float]] = {}

    def initialize(self) -> None:
        self._flows.clear()
        self._cooldown.clear()
        logger.debug(
            "PortScanRule initialised (threshold=%d, window=%ds).",
            self.threshold,
            self.window_seconds,
        )

    def process_packet(self, packet: Packet) -> None:
        """Record TCP connection probes (excluding ACK/established replies) and UDP probes."""
        if packet.protocol not in ("TCP", "UDP"):
            return
        if packet.dst_port is None:
            return

        if packet.protocol == "TCP" and packet.flags:
            flags_upper = packet.flags.upper()
            # Ignore SYN-ACK / ACK / PSH-ACK established traffic and server replies.
            if "A" in flags_upper:
                return

        src = packet.src_ip
        if src not in self._flows:
            self._flows[src] = _PortScanFlow()

        self._flows[src].add(packet.timestamp, packet.dst_ip or "", packet.dst_port, packet.protocol)

    def evaluate(self) -> Optional[ThreatEvent]:
        """Return first ThreatEvent exceeding threshold, or None."""
        now_ts = _utc_now()
        now_mono = time.monotonic()
        cutoff_wall = datetime.now(timezone.utc).timestamp() - self.window_seconds

        if len(self._cooldown) > 512:
            self._cooldown = {
                ip: val for ip, val in self._cooldown.items()
                if now_mono - val[1] < self.cooldown_seconds
            }

        for src_ip, flow in list(self._flows.items()):
            flow.evict_old(cutoff_wall)
            unique_count = flow.unique_port_count()

            if unique_count == 0:
                del self._flows[src_ip]
                continue
            if unique_count < self.threshold:
                continue

            severity = _scan_severity(unique_count)

            if src_ip in self._cooldown:
                prev_severity, prev_time = self._cooldown[src_ip]
                if now_mono - prev_time < self.cooldown_seconds:
                    if _SEVERITY_ORDER.get(severity, 0) <= _SEVERITY_ORDER.get(prev_severity, 0):
                        continue

            confidence = _scan_confidence(unique_count, self.threshold)
            event = self._build_event(src_ip, flow, unique_count, severity, confidence, now_ts)
            self._cooldown[src_ip] = (severity, now_mono)
            return event

        return None

    def generate_event(self) -> ThreatEvent:
        raise NotImplementedError("Use evaluate() to generate events.")

    def explain(self, event: ThreatEvent) -> Explanation:
        port_count = event.evidence.get("unique_port_count", event.packet_count)
        window = event.evidence.get("time_window_seconds", self.window_seconds)
        action = "Blocked." if event.blocked else "Monitoring."

        text = (
            f"Detected connection attempts to {port_count} unique ports from "
            f"{event.source_ip} within {window}s. {action}"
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
        self._flows.clear()
        self._cooldown.clear()
        logger.debug("PortScanRule cleaned up.")

    def _build_event(
        self,
        src_ip: str,
        flow: "_PortScanFlow",
        unique_count: int,
        severity: str,
        confidence: int,
        timestamp: str,
    ) -> ThreatEvent:
        scanned_ports = sorted(flow.unique_ports())[:20]
        protocol = flow.dominant_protocol()

        evidence = {
            "source_ip": src_ip,
            "scanned_ports": scanned_ports,
            "unique_port_count": unique_count,
            "time_window_seconds": self.window_seconds,
            "confidence_score": confidence,
            "protocol": protocol,
        }

        return ThreatEvent(
            event_id=str(uuid.uuid4()),
            timestamp=timestamp,
            attack_type=self.attack_type,
            source_ip=src_ip,
            destination_ip=None,
            source_port=None,
            destination_port=None,
            protocol=protocol,
            rule_name=self.rule_name,
            severity=severity,
            confidence=confidence,
            packet_count=unique_count,
            evidence=evidence,
        )


class _PortScanFlow:
    """Per-IP port scan tracker using a deque and port set."""

    def __init__(self) -> None:
        # deque of (epoch_float, dst_ip, dst_port, protocol)
        self._entries: deque = deque()
        self._port_set: set = set()

    def add(self, timestamp: str, dst_ip: str, dst_port: int, protocol: str = "TCP") -> None:
        epoch = _iso_to_epoch(timestamp)
        self._entries.append((epoch, dst_ip, dst_port, protocol))
        self._port_set.add((dst_ip, dst_port))

    def evict_old(self, cutoff_epoch: float) -> None:
        changed = False
        while self._entries and self._entries[0][0] < cutoff_epoch:
            self._entries.popleft()
            changed = True
        if changed:
            self._port_set = {(d, p) for _, d, p, _ in self._entries}

    def unique_port_count(self) -> int:
        return len(self._port_set)

    def unique_ports(self) -> list[int]:
        return list({p for _, p in self._port_set})

    def dominant_protocol(self) -> str:
        if not self._entries:
            return "TCP"
        udp_count = sum(1 for _, _, _, proto in self._entries if proto == "UDP")
        return "UDP" if udp_count > len(self._entries) / 2 else "TCP"


def _scan_severity(count: int) -> str:
    if count >= 80:
        return "Critical"
    if count >= 40:
        return "High"
    return "Medium"


def _scan_confidence(count: int, threshold: int) -> int:
    if threshold <= 0:
        return 100
    raw = min(count / threshold, 2.0) / 2.0 * 100
    return min(int(round(raw)), 100)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _iso_to_epoch(ts: str) -> float:
    try:
        return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except Exception:
        return 0.0
