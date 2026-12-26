"""
dns_tunnel.py — DNS Tunneling heuristic detection rule for PacketSense IDPS.

Analyses UDP port-53 query names for three indicators of DNS tunneling:
  (a) Max DNS label length > dns_tunnel_label_max_len (default 50)
  (b) Rate of TXT/NULL record queries > dns_tunnel_txt_rate_threshold (default 5)
  (c) Mean Shannon entropy of query labels > dns_tunnel_entropy_threshold (default 3.5)

Confidence is capped at 80 because DNS heuristics can overlap with high-entropy
CDN / resolver labels.
"""

from __future__ import annotations

import logging
import math
import time
import uuid
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Optional

from detection.parsers.packet_decoder import Packet
from detection.rules.base_rule import BaseRule, Explanation, ThreatEvent

logger = logging.getLogger("netguard.rule.dns_tunnel")

_RECOMMENDATION = (
    "Inspect DNS traffic from this source for signs of data exfiltration. "
    "Consider blocking external DNS and routing all DNS through an internal resolver "
    "with query logging and anomaly detection."
)

_DEFAULT_WINDOW = 60
_DEFAULT_LABEL_MAX_LEN = 50
_DEFAULT_TXT_RATE = 5
_DEFAULT_ENTROPY = 3.5

_QTYPE_TXT = 16
_QTYPE_NULL = 10


def _entropy(s: str) -> float:
    """Shannon entropy in bits/char. Returns 0.0 for empty or single-char strings."""
    if not s:
        return 0.0
    counts = Counter(s.lower())
    total = len(s)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _parse_dns_qname(payload: bytes) -> tuple[str, int]:
    """Extract first QNAME and QTYPE from RFC 1035 DNS question section."""
    try:
        offset = 12
        if len(payload) <= offset:
            return ("", 0)

        labels: list[str] = []
        while offset < len(payload):
            length = payload[offset]
            offset += 1
            if length == 0:
                break
            if length & 0xC0:
                return ("", 0)
            if offset + length > len(payload):
                return ("", 0)
            labels.append(payload[offset: offset + length].decode("ascii", errors="replace"))
            offset += length

        qname = ".".join(labels)
        if offset + 2 > len(payload):
            return (qname, 0)
        qtype = (payload[offset] << 8) | payload[offset + 1]
        return (qname, qtype)
    except Exception:  # noqa: BLE001
        return ("", 0)


class DnsTunnelRule(BaseRule):
    """Heuristic DNS tunneling detection rule."""

    rule_name: str = "DNS_TUNNEL_001"
    attack_type: str = "DNS Tunneling"

    def __init__(
        self,
        window_seconds: Optional[int] = None,
        label_max_len: Optional[int] = None,
        txt_rate_threshold: Optional[int] = None,
        entropy_threshold: Optional[float] = None,
        cooldown_seconds: int = 10,
    ) -> None:
        super().__init__()
        self._explicit_window = window_seconds
        self._explicit_label_max_len = label_max_len
        self._explicit_txt_rate = txt_rate_threshold
        self._explicit_entropy = entropy_threshold
        self.cooldown_seconds = cooldown_seconds
        self._queries: dict[str, deque] = {}
        self._pending: list[ThreatEvent] = []
        self._cooldown: dict[str, float] = {}
        self._window: int = window_seconds if window_seconds is not None else _DEFAULT_WINDOW
        self._label_max_len: int = label_max_len if label_max_len is not None else _DEFAULT_LABEL_MAX_LEN
        self._txt_rate_threshold: int = txt_rate_threshold if txt_rate_threshold is not None else _DEFAULT_TXT_RATE
        self._entropy_threshold: float = entropy_threshold if entropy_threshold is not None else _DEFAULT_ENTROPY

    def initialize(self) -> None:
        """Reset all state and load configured thresholds."""
        self._queries.clear()
        self._pending.clear()
        self._cooldown.clear()

        self._window = self._explicit_window if self._explicit_window is not None else _DEFAULT_WINDOW
        self._label_max_len = (
            self._explicit_label_max_len if self._explicit_label_max_len is not None else _DEFAULT_LABEL_MAX_LEN
        )
        self._txt_rate_threshold = (
            self._explicit_txt_rate if self._explicit_txt_rate is not None else _DEFAULT_TXT_RATE
        )
        self._entropy_threshold = (
            self._explicit_entropy if self._explicit_entropy is not None else _DEFAULT_ENTROPY
        )

        try:
            from backend.api.dependencies import get_config
            cfg = get_config()
            if cfg is not None:
                if self._explicit_window is None and cfg.get("dns_tunnel_window") is not None:
                    self._window = int(cfg.get("dns_tunnel_window"))
                if self._explicit_label_max_len is None and cfg.get("dns_tunnel_label_max_len") is not None:
                    self._label_max_len = int(cfg.get("dns_tunnel_label_max_len"))
                if self._explicit_txt_rate is None and cfg.get("dns_tunnel_txt_rate_threshold") is not None:
                    self._txt_rate_threshold = int(cfg.get("dns_tunnel_txt_rate_threshold"))
                if self._explicit_entropy is None and cfg.get("dns_tunnel_entropy_threshold") is not None:
                    self._entropy_threshold = float(cfg.get("dns_tunnel_entropy_threshold"))
        except Exception:  # noqa: BLE001
            pass

        logger.debug(
            "DnsTunnelRule initialised (window=%ds, label_max=%d, txt_rate=%d, entropy=%.2f).",
            self._window,
            self._label_max_len,
            self._txt_rate_threshold,
            self._entropy_threshold,
        )

    def process_packet(self, packet: Packet) -> None:
        """Inspect UDP port-53 packets for DNS tunneling indicators."""
        try:
            if packet.protocol != "UDP":
                return
            if packet.dst_port != 53:
                return

            payload = packet.payload or b""
            qname, qtype = _parse_dns_qname(payload)
            if not qname:
                return

            src = packet.src_ip
            now_mono = time.monotonic()
            cutoff = now_mono - self._window

            if src not in self._queries:
                self._queries[src] = deque()

            dq = self._queries[src]
            while dq and dq[0][0] < cutoff:
                dq.popleft()

            dq.append((now_mono, qname, qtype))

            last_emitted = self._cooldown.get(src)
            if last_emitted is not None and (now_mono - last_emitted) < self.cooldown_seconds:
                return

            indicators = self._evaluate_indicators(dq)
            if not indicators:
                return

            self._cooldown[src] = now_mono
            self._pending.append(self._build_event(src, dq, indicators))

        except Exception:  # noqa: BLE001
            logger.debug("DnsTunnelRule.process_packet: suppressed exception", exc_info=True)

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
        indicators = event.evidence.get("triggered_indicators", [])
        entropy = event.evidence.get("avg_entropy", 0.0)
        label_len = event.evidence.get("max_label_length", 0)
        txt_count = event.evidence.get("txt_query_count", 0)
        action = "Blocked." if event.blocked else "Monitoring."

        parts = []
        if "label_length" in indicators:
            parts.append(f"max label length {label_len}")
        if "txt_rate" in indicators:
            parts.append(f"{txt_count} TXT/NULL queries")
        if "entropy" in indicators:
            parts.append(f"avg entropy {entropy:.2f} bits/char")

        detail = "; ".join(parts) if parts else "suspicious DNS patterns"
        text = f"Potential DNS tunneling from {event.source_ip}: {detail}. {action}"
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
        self._queries.clear()
        self._pending.clear()
        self._cooldown.clear()
        logger.debug("DnsTunnelRule cleaned up.")

    def _evaluate_indicators(self, dq: deque) -> list[str]:
        fired: list[str] = []
        all_qnames = [entry[1] for entry in dq]
        all_qtypes = [entry[2] for entry in dq]

        max_label = 0
        for qname in all_qnames:
            for label in qname.split("."):
                if len(label) > max_label:
                    max_label = len(label)
        if max_label > self._label_max_len:
            fired.append("label_length")

        txt_count = sum(1 for qt in all_qtypes if qt in (_QTYPE_TXT, _QTYPE_NULL))
        if txt_count > self._txt_rate_threshold:
            fired.append("txt_rate")

        all_labels = []
        for qname in all_qnames:
            all_labels.extend(label for label in qname.split(".") if label)
        if all_labels:
            avg_ent = sum(_entropy(lbl) for lbl in all_labels) / len(all_labels)
            if avg_ent > self._entropy_threshold:
                fired.append("entropy")

        return fired

    def _build_event(self, src_ip: str, dq: deque, indicators: list[str]) -> ThreatEvent:
        all_qnames = [entry[1] for entry in dq]
        all_qtypes = [entry[2] for entry in dq]

        max_label = 0
        for qname in all_qnames:
            for label in qname.split("."):
                if len(label) > max_label:
                    max_label = len(label)

        txt_count = sum(1 for qt in all_qtypes if qt in (_QTYPE_TXT, _QTYPE_NULL))

        all_labels = []
        for qname in all_qnames:
            all_labels.extend(label for label in qname.split(".") if label)
        avg_ent = (
            round(sum(_entropy(lbl) for lbl in all_labels) / len(all_labels), 2)
            if all_labels else 0.0
        )

        sample = list(dict.fromkeys(all_qnames))[:5]

        if len(indicators) >= 2:
            severity = "High"
        elif indicators == ["txt_rate"]:
            severity = "Low"
        else:
            severity = "Medium"

        raw_confidence = 40 + (len(indicators) - 1) * 20
        confidence = min(raw_confidence, 80)

        evidence = {
            "triggered_indicators": indicators,
            "max_label_length": max_label,
            "txt_query_count": txt_count,
            "avg_entropy": avg_ent,
            "sample_queries": sample,
        }

        return ThreatEvent(
            event_id=str(uuid.uuid4()),
            timestamp=_utc_now(),
            attack_type=self.attack_type,
            source_ip=src_ip,
            destination_ip=None,
            source_port=None,
            destination_port=53,
            protocol="UDP",
            rule_name=self.rule_name,
            severity=severity,
            confidence=confidence,
            packet_count=len(dq),
            evidence=evidence,
        )


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
