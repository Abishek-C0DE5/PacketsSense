"""
explain_service.py — Explainability Engine for PacketSense IDPS.

Converts every ThreatEvent into a deterministic, human-readable Explanation
object with attack-specific plain-English summaries, structured evidence,
and actionable remediation advice across all 8 detection rules.
"""

from __future__ import annotations

import logging

from detection.rules.base_rule import Explanation, ThreatEvent

logger = logging.getLogger("netguard.explainability_engine")

_VALID_SEVERITIES = frozenset({"Low", "Medium", "High", "Critical"})

_RECOMMENDATIONS: dict[str, str] = {
    "SYN Flood": (
        "Investigate the source host, enable TCP SYN cookies, and verify whether the traffic is legitimate."
    ),
    "Port Scan": (
        "Review exposed services, close unnecessary ports, and verify firewall rules."
    ),
    "SQL Injection": (
        "Inspect application logs and enforce input sanitization and parameterized queries on affected endpoints."
    ),
    "Brute Force": (
        "Enable account lockout policies, enforce strong credentials/MFA, and review authentication logs."
    ),
    "ARP Spoofing": (
        "Verify gateway configuration, inspect LAN hosts for unauthorized ARP entries, and consider Dynamic ARP Inspection."
    ),
    "ICMP Flood": (
        "Rate-limit ICMP Echo Requests at the perimeter and verify whether the source is running an authorized network probe."
    ),
    "Slow HTTP": (
        "Enforce strict HTTP header timeouts, limit concurrent connections per IP, and review web server keep-alive settings."
    ),
    "DNS Tunneling": (
        "Inspect DNS query logs from this source for covert data exfiltration and restrict outbound DNS to internal resolvers."
    ),
    "ML Anomaly": (
        "Inspect the flow evidence and top anomaly indicators; block or rate-limit the source IP if the behavior is unauthorized."
    ),
}

_DEFAULT_RECOMMENDATION = "Review the incident evidence and consult your security team."
_WHITELIST_ANNOTATION = "Whitelisted device — monitoring only, no block applied."


class ExplainabilityEngine:
    """Generates plain-English Explanation objects for every ThreatEvent."""

    def __init__(self, whitelist_manager=None) -> None:
        self._whitelist_manager = whitelist_manager

    def explain(self, event: ThreatEvent) -> Explanation:
        """
        Generate a plain-English Explanation for `event`.

        Never raises — falls back to a safe Explanation on any internal error.
        """
        try:
            return self._explain_internal(event)
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "ExplainabilityEngine: failed to explain event %s — %s: %s",
                getattr(event, "event_id", "?"),
                type(exc).__name__,
                exc,
                exc_info=True,
            )
            return self._fallback_explanation(event)

    def _explain_internal(self, event: ThreatEvent) -> Explanation:
        text = self._build_text(event)

        if self._check_whitelist(event.source_ip):
            text = text.rstrip(" .")
            text = f"{text}. {_WHITELIST_ANNOTATION}" if text else _WHITELIST_ANNOTATION

        if len(text) > 500:
            text = text[:497] + "..."

        if not text.strip():
            text = f"Security event detected from {event.source_ip}."

        recommendation = self._get_recommendation(event.attack_type)
        severity = event.severity if event.severity in _VALID_SEVERITIES else "High"
        confidence = max(0, min(100, int(event.confidence)))

        return Explanation(
            attack_name=event.attack_type,
            rule_triggered=event.rule_name,
            plain_english_text=text,
            evidence=event.evidence,
            confidence_score=confidence,
            severity=severity,
            recommendation=recommendation,
        )

    def _build_text(self, event: ThreatEvent) -> str:
        attack = event.attack_type
        src = event.source_ip
        if not isinstance(event.evidence, dict):
            raise TypeError("event.evidence must be a dict")
        ev = event.evidence
        action = "Blocked." if event.blocked else "Monitored — not blocked."

        if attack == "SYN Flood":
            count = ev.get("syn_packet_count", event.packet_count)
            window = ev.get("time_window_seconds", 3)
            threshold = ev.get("threshold", 100)
            return (
                f"Detected {count} SYN packets from {src} within {window}s. "
                f"The threshold of {threshold} was exceeded. {action}"
            )

        if attack == "Port Scan":
            port_count = ev.get("unique_port_count", event.packet_count)
            window = ev.get("time_window_seconds", 10)
            return (
                f"Detected connection attempts to {port_count} unique ports "
                f"from {src} within {window}s. {action}"
            )

        if attack == "SQL Injection":
            pattern = ev.get("matched_pattern", "SQL pattern")
            dst = ev.get("destination_ip", event.destination_ip or "")
            url = ev.get("request_url", "")
            url_part = f" ({url})" if url else ""
            return (
                f"Detected SQL injection pattern '{pattern}' in HTTP request "
                f"from {src} to {dst}{url_part}. {action}"
            )

        if attack == "Brute Force":
            count = ev.get("failure_count", event.packet_count)
            window = ev.get("time_window_seconds", 60)
            service = ev.get("target_service", "Unknown")
            return (
                f"Detected {count} authentication attempts from {src} "
                f"within {window}s targeting {service}. {action}"
            )

        if attack == "ARP Spoofing":
            ip = ev.get("conflicting_ip", src)
            macs = ev.get("conflicting_macs", [])
            macs_str = ", ".join(macs) if macs else "multiple MAC addresses"
            return (
                f"Detected conflicting ARP responses for IP {ip}: "
                f"MAC addresses {macs_str}. {action}"
            )

        if attack == "ICMP Flood":
            count = ev.get("icmp_packet_count", event.packet_count)
            window = ev.get("time_window_seconds", 3)
            threshold = ev.get("threshold", 100)
            if ev.get("smurf_pattern"):
                return (
                    f"Detected Smurf broadcast attack from {src}: "
                    f"{count} ICMP Echo Requests targeting a broadcast address within {window}s. {action}"
                )
            return (
                f"Detected {count} ICMP Echo Requests from {src} within {window}s "
                f"(threshold: {threshold}). {action}"
            )

        if attack == "Slow HTTP":
            count = ev.get("concurrent_connections", event.packet_count)
            timeout = ev.get("connection_timeout_seconds", 10)
            threshold = ev.get("threshold", 10)
            return (
                f"Detected {count} incomplete slow HTTP connections from {src} "
                f"held open longer than {timeout}s (threshold: {threshold}). {action}"
            )

        if attack == "DNS Tunneling":
            indicators = ev.get("triggered_indicators", [])
            parts = []
            if "label_length" in indicators:
                parts.append(f"max label length {ev.get('max_label_length', 0)}")
            if "txt_rate" in indicators:
                parts.append(f"{ev.get('txt_query_count', 0)} TXT/NULL queries")
            if "entropy" in indicators:
                parts.append(f"avg entropy {ev.get('avg_entropy', 0.0):.2f} bits/char")
            detail = "; ".join(parts) if parts else "anomalous DNS query patterns"
            return f"Detected potential DNS tunneling from {src} ({detail}). {action}"

        if attack == "ML Anomaly":
            category = ev.get("predicted_category", "Suspicious Flow")
            prob = ev.get("attack_probability")
            prob_str = f"{float(prob) * 100:.0f}%" if isinstance(prob, (int, float)) else f"{event.confidence}%"
            indicators = ev.get("top_indicators") or []
            detail = "; ".join(str(x) for x in indicators[:2]) if indicators else "anomalous network flow behavior"
            return (
                f"ML detector classified traffic from {src} as {category} "
                f"({prob_str} confidence: {detail}). {action}"
            )

        return (
            f"Security event detected from {src} — "
            f"rule {event.rule_name} triggered. {action}"
        )

    def _get_recommendation(self, attack_type: str) -> str:
        return _RECOMMENDATIONS.get(attack_type, _DEFAULT_RECOMMENDATION)

    def _check_whitelist(self, ip: str) -> bool:
        if self._whitelist_manager is None:
            return False
        try:
            return bool(self._whitelist_manager.is_whitelisted(ip))
        except Exception:
            return False

    def _fallback_explanation(self, event: ThreatEvent) -> Explanation:
        severity = event.severity if event.severity in _VALID_SEVERITIES else "High"
        confidence = max(0, min(100, int(getattr(event, "confidence", 50))))
        return Explanation(
            attack_name=getattr(event, "attack_type", "Unknown"),
            rule_triggered=getattr(event, "rule_name", "UNKNOWN"),
            plain_english_text=(
                "A security event was detected. "
                "Details unavailable due to an internal error."
            ),
            evidence=getattr(event, "evidence", {}),
            confidence_score=confidence,
            severity=severity,
            recommendation=_DEFAULT_RECOMMENDATION,
        )
