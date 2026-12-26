"""
icmp_flood.py — ICMP Flood detection rule for PacketSense IDPS.

Detects ICMP Echo Request floods and Smurf broadcast-amplification attacks by
counting ICMP type-8 packets per source IP within a configurable sliding window.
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

logger = logging.getLogger("netguard.rule.icmp_flood")

_RECOMMENDATION = (
    "Rate-limit or block the offending source IP at the network perimeter. "
    "Verify whether the traffic is a legitimate network probe."
)

_DEFAULT_THRESHOLD = 100
_DEFAULT_WINDOW = 3.0


class IcmpFloodRule(BaseRule):
    """Detects ICMP Echo Request floods and Smurf attacks."""

    rule_name: str = "ICMP_FLOOD_001"
    attack_type: str = "ICMP Flood"

    def __init__(
        self,
        threshold: Optional[int] = None,
        window_seconds: Optional[float] = None,
        cooldown_seconds: int = 10,
    ) -> None:
        super().__init__()
        self._explicit_threshold = threshold
        self._explicit_window = window_seconds
        self.cooldown_seconds = cooldown_seconds
        self._flow: dict[str, deque] = {}
        self._first_seen: dict[str, str] = {}
        self._dst_ips: dict[str, list] = {}
        self._pending: list[ThreatEvent] = []
        self._cooldown: dict[str, float] = {}
        self._threshold: int = threshold if threshold is not None else _DEFAULT_THRESHOLD
        self._window: float = float(window_seconds) if window_seconds is not None else _DEFAULT_WINDOW

    def initialize(self) -> None:
        """Reset all state and load configured thresholds."""
        self._flow.clear()
        self._first_seen.clear()
        self._dst_ips.clear()
        self._pending.clear()
        self._cooldown.clear()

        if self._explicit_threshold is not None and self._explicit_window is not None:
            self._threshold = int(self._explicit_threshold)
            self._window = float(self._explicit_window)
        else:
            self._threshold = self._explicit_threshold or _DEFAULT_THRESHOLD
            self._window = float(self._explicit_window) if self._explicit_window is not None else _DEFAULT_WINDOW
            try:
                from backend.api.dependencies import get_config
                cfg = get_config()
                if cfg is not None:
                    if self._explicit_threshold is None:
                        t_val = cfg.get("icmp_flood_threshold")
                        if t_val is not None:
                            self._threshold = int(t_val)
                    if self._explicit_window is None:
                        w_val = cfg.get("icmp_flood_window")
                        if w_val is not None:
                            self._window = float(w_val)
            except Exception:  # noqa: BLE001
                pass

        logger.debug(
            "IcmpFloodRule initialised (threshold=%d, window=%.1fs).",
            self._threshold,
            self._window,
        )

    def process_packet(self, packet: Packet) -> None:
        """Inspect ICMP Echo Request packets (type 8) for flood / Smurf patterns."""
        try:
            if packet.protocol != "ICMP":
                return
            if packet.icmp_type != 8:
                return

            src = packet.src_ip
            dst = packet.dst_ip or ""
            now_mono = time.monotonic()
            cutoff = now_mono - self._window

            if src not in self._flow:
                self._flow[src] = deque()
                self._first_seen[src] = _utc_now()
                self._dst_ips[src] = []

            dq = self._flow[src]
            while dq and dq[0] < cutoff:
                dq.popleft()

            dq.append(now_mono)

            dst_list = self._dst_ips[src]
            if dst and (not dst_list or dst_list[-1] != dst):
                dst_list.append(dst)
                if len(dst_list) > 10:
                    dst_list.pop(0)

            is_smurf = dst == "255.255.255.255" or dst.endswith(".255")
            count = len(dq)

            if count < self._threshold and not is_smurf:
                return

            last_emitted = self._cooldown.get(src)
            if last_emitted is not None and (now_mono - last_emitted) < self.cooldown_seconds:
                return

            for existing in self._pending:
                if existing.source_ip == src:
                    updated = self._build_event(src, count, is_smurf)
                    existing.severity = updated.severity
                    existing.confidence = updated.confidence
                    existing.packet_count = updated.packet_count
                    existing.evidence = updated.evidence
                    return

            self._pending.append(self._build_event(src, count, is_smurf))

        except Exception:  # noqa: BLE001
            logger.debug("IcmpFloodRule.process_packet: suppressed exception", exc_info=True)

    def evaluate(self) -> Optional[ThreatEvent]:
        """Return and consume the first pending ThreatEvent, or None."""
        try:
            if not self._pending:
                return None
            event = self._pending.pop(0)
            self._cooldown[event.source_ip] = time.monotonic()
            return event
        except Exception:  # noqa: BLE001
            return None

    def generate_event(self) -> ThreatEvent:
        raise NotImplementedError("Use process_packet() + evaluate() instead.")

    def explain(self, event: ThreatEvent) -> Explanation:
        count = event.evidence.get("icmp_packet_count", event.packet_count)
        window = event.evidence.get("time_window_seconds", self._window)
        threshold = event.evidence.get("threshold", self._threshold)
        smurf = event.evidence.get("smurf_pattern", False)
        action = "Blocked." if event.blocked else "Monitoring."

        if smurf:
            text = (
                f"Detected Smurf attack from {event.source_ip}: "
                f"{count} ICMP Echo Requests to a broadcast address within {window}s. {action}"
            )
        else:
            text = (
                f"Detected {count} ICMP Echo Requests from {event.source_ip} "
                f"within {window}s (threshold: {threshold}). {action}"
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
        self._flow.clear()
        self._first_seen.clear()
        self._dst_ips.clear()
        self._pending.clear()
        self._cooldown.clear()
        logger.debug("IcmpFloodRule cleaned up.")

    def _build_event(self, src_ip: str, count: int, is_smurf: bool) -> ThreatEvent:
        if is_smurf:
            severity = "Critical"
        elif count < 2 * self._threshold:
            severity = "Medium"
        elif count < 4 * self._threshold:
            severity = "High"
        else:
            severity = "Critical"

        confidence = min(int(round(min(count / self._threshold, 2.0) / 2.0 * 100)), 100)

        sample_dst = list(self._dst_ips.get(src_ip, []))[:5]
        evidence = {
            "icmp_packet_count": count,
            "time_window_seconds": self._window,
            "threshold": self._threshold,
            "smurf_pattern": is_smurf,
            "sample_dst_ips": sample_dst,
            "first_seen": self._first_seen.get(src_ip, _utc_now()),
        }

        return ThreatEvent(
            event_id=str(uuid.uuid4()),
            timestamp=_utc_now(),
            attack_type=self.attack_type,
            source_ip=src_ip,
            destination_ip=sample_dst[0] if sample_dst else None,
            source_port=None,
            destination_port=None,
            protocol="ICMP",
            rule_name=self.rule_name,
            severity=severity,
            confidence=confidence,
            packet_count=count,
            evidence=evidence,
        )


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
