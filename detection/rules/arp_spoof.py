"""
arp_spoof.py — ARP Spoofing detection rule for PacketSense IDPS.

Detects ARP spoofing (man-in-the-middle) attacks by identifying when two or
more different MAC addresses claim the same IP address in ARP replies within
a 300-second window.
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

logger = logging.getLogger("netguard.rule.arp_spoof")

_RECOMMENDATION = (
    "Verify gateway configuration and inspect network devices for unauthorized ARP entries."
)

_WINDOW_SECONDS = 300


class ArpSpoofRule(BaseRule):
    """Detects ARP spoofing attacks on the local network."""

    rule_name: str = "ARP_SPOOF_001"
    attack_type: str = "ARP Spoofing"

    def __init__(self, cooldown_seconds: int = 10) -> None:
        super().__init__()
        self.cooldown_seconds = cooldown_seconds
        self._ip_entries: dict[str, deque] = {}
        self._ip_first_seen: dict[str, str] = {}
        self._ip_last_seen: dict[str, str] = {}
        self._pending: list[dict] = []
        self._cooldown: dict[str, float] = {}

    def initialize(self) -> None:
        self._ip_entries.clear()
        self._ip_first_seen.clear()
        self._ip_last_seen.clear()
        self._pending.clear()
        self._cooldown.clear()
        logger.debug("ArpSpoofRule initialised.")

    def process_packet(self, packet: Packet) -> None:
        """Inspect ARP reply packets (opcode 2) for conflicting IP-to-MAC mappings."""
        if packet.protocol != "ARP":
            return
        if packet.arp_op != 2:
            return

        mac = packet.hw_src
        if not mac:
            return

        claimed_ip = packet.src_ip
        if not claimed_ip:
            return

        now_str = _utc_now()
        now_mono = time.monotonic()
        cutoff = now_mono - _WINDOW_SECONDS

        if claimed_ip not in self._ip_entries:
            self._ip_entries[claimed_ip] = deque()
            self._ip_first_seen[claimed_ip] = now_str

        dq = self._ip_entries[claimed_ip]

        while dq and dq[0][0] < cutoff:
            dq.popleft()

        dq.append((now_mono, mac))
        self._ip_last_seen[claimed_ip] = now_str

        macs = {m for _, m in dq}
        if len(macs) < 2:
            return

        logger.debug("ArpSpoofRule: IP %s now has MACs: %s", claimed_ip, macs)

        for entry in self._pending:
            if entry["ip"] == claimed_ip:
                entry["macs"] = set(macs)
                entry["timestamp"] = now_str
                return

        last_emitted = self._cooldown.get(claimed_ip)
        if last_emitted is not None and (now_mono - last_emitted) < self.cooldown_seconds:
            return

        self._cooldown[claimed_ip] = now_mono
        self._pending.append({
            "ip": claimed_ip,
            "macs": set(macs),
            "timestamp": now_str,
        })

    def evaluate(self) -> Optional[ThreatEvent]:
        if not self._pending:
            return None
        item = self._pending.pop(0)
        return self._build_event(item["ip"], item["macs"], item["timestamp"])

    def generate_event(self) -> ThreatEvent:
        raise NotImplementedError("Use process_packet() + evaluate() instead.")

    def explain(self, event: ThreatEvent) -> Explanation:
        conflicting_ip = event.evidence.get("conflicting_ip", event.source_ip)
        macs = event.evidence.get("conflicting_macs", [])
        macs_str = ", ".join(macs) if macs else "multiple MACs"
        action = "Blocked." if event.blocked else "Monitoring."

        text = (
            f"Detected conflicting ARP responses for IP {conflicting_ip}: "
            f"MAC addresses {macs_str}. {action}"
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
        self._ip_entries.clear()
        self._ip_first_seen.clear()
        self._ip_last_seen.clear()
        self._pending.clear()
        self._cooldown.clear()
        logger.debug("ArpSpoofRule cleaned up.")

    def _build_event(
        self,
        conflicting_ip: str,
        macs: set[str],
        timestamp: str,
    ) -> ThreatEvent:
        macs_list = sorted(macs)[:5]
        mac_count = len(macs)
        confidence = 100 if mac_count >= 3 else 97

        evidence = {
            "conflicting_ip": conflicting_ip,
            "conflicting_macs": macs_list,
            "mac_count": mac_count,
            "first_observed_timestamp": self._ip_first_seen.get(conflicting_ip, timestamp),
            "most_recent_timestamp": self._ip_last_seen.get(conflicting_ip, timestamp),
        }

        return ThreatEvent(
            event_id=str(uuid.uuid4()),
            timestamp=timestamp,
            attack_type=self.attack_type,
            source_ip=conflicting_ip,
            destination_ip=None,
            source_port=None,
            destination_port=None,
            protocol="ARP",
            rule_name=self.rule_name,
            severity="High",
            confidence=confidence,
            packet_count=mac_count,
            evidence=evidence,
        )


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
