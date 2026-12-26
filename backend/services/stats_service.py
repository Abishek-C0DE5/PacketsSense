"""
stats_service.py — StatsService for PacketSense IDPS.

Aggregates live packet-rate counters and historical DB statistics for the
dashboard, statistics, and detection-rules endpoints.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from typing import Optional

logger = logging.getLogger("netguard.stats_service")

_HEALTH_DEDUCTIONS: dict[str, int] = {
    "SYN Flood": 15,
    "Port Scan": 8,
    "SQL Injection": 12,
    "Brute Force": 10,
    "ARP Spoofing": 20,
    "ICMP Flood": 8,
    "Slow HTTP": 5,
    "DNS Tunneling": 10,
    "ML Anomaly": 10,
}

_RULE_CATALOG: list[dict] = [
    {
        "rule_name": "SYN_FLOOD_001",
        "config_key": "syn_flood",
        "attack_type": "SYN Flood",
        "protocol": "TCP",
        "threshold_key": "syn_flood_threshold",
        "window_key": "syn_flood_window",
        "default_threshold": 100,
        "default_window": 3,
        "severity": "High",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1499",
        "description": "Triggers when a source IP sends pure TCP SYN packets exceeding the threshold within the sliding window.",
    },
    {
        "rule_name": "PORT_SCAN_001",
        "config_key": "port_scan",
        "attack_type": "Port Scan",
        "protocol": "TCP / UDP",
        "threshold_key": "port_scan_threshold",
        "window_key": "port_scan_window",
        "default_threshold": 20,
        "default_window": 10,
        "severity": "Medium",
        "mitre_tactic": "Reconnaissance",
        "mitre_technique": "T1595",
        "description": "Triggers when a source IP probes distinct destination ports exceeding the threshold within the window.",
    },
    {
        "rule_name": "SQL_INJECTION_001",
        "config_key": "sql_injection",
        "attack_type": "SQL Injection",
        "protocol": "TCP (HTTP)",
        "threshold_key": None,
        "window_key": None,
        "default_threshold": 1,
        "default_window": None,
        "severity": "High",
        "mitre_tactic": "Initial Access",
        "mitre_technique": "T1190",
        "description": "Matches SQL injection payloads (raw and URL-decoded) in plaintext HTTP requests.",
    },
    {
        "rule_name": "BRUTE_FORCE_001",
        "config_key": "brute_force",
        "attack_type": "Brute Force",
        "protocol": "TCP (SSH/HTTP/FTP)",
        "threshold_key": "brute_force_threshold",
        "window_key": "brute_force_window",
        "default_threshold": 10,
        "default_window": 60,
        "severity": "Medium",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
        "description": "Triggers when repeated login or connection attempts against SSH, HTTP, or FTP exceed the threshold.",
    },
    {
        "rule_name": "ARP_SPOOF_001",
        "config_key": "arp_spoof",
        "attack_type": "ARP Spoofing",
        "protocol": "ARP",
        "threshold_key": None,
        "window_key": None,
        "default_threshold": 2,
        "default_window": 300,
        "severity": "High",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1557",
        "description": "Triggers when two or more distinct MAC addresses claim the same IP in ARP replies.",
    },
    {
        "rule_name": "ICMP_FLOOD_001",
        "config_key": "icmp_flood",
        "attack_type": "ICMP Flood",
        "protocol": "ICMP",
        "threshold_key": "icmp_flood_threshold",
        "window_key": "icmp_flood_window",
        "default_threshold": 100,
        "default_window": 3,
        "severity": "High",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1498",
        "description": "Triggers on high-rate ICMP Echo Request floods or Smurf broadcast amplification.",
    },
    {
        "rule_name": "SLOW_HTTP_001",
        "config_key": "slow_http",
        "attack_type": "Slow HTTP",
        "protocol": "TCP (HTTP)",
        "threshold_key": "slow_http_threshold",
        "window_key": "slow_http_window",
        "default_threshold": 10,
        "default_window": 10,
        "severity": "Medium",
        "mitre_tactic": "Impact",
        "mitre_technique": "T1499",
        "description": "Triggers on Slowloris-style incomplete HTTP connections held open past the timeout.",
    },
    {
        "rule_name": "DNS_TUNNEL_001",
        "config_key": "dns_tunnel",
        "attack_type": "DNS Tunneling",
        "protocol": "UDP (DNS)",
        "threshold_key": "dns_tunnel_txt_rate_threshold",
        "window_key": "dns_tunnel_window",
        "default_threshold": 5,
        "default_window": 60,
        "severity": "Medium",
        "mitre_tactic": "Command and Control",
        "mitre_technique": "T1071.004",
        "description": "Heuristic detector for long DNS labels, elevated TXT/NULL rates, and high label Shannon entropy.",
    },
    {
        "rule_name": "ML_ANOMALY_001",
        "config_key": "ml_anomaly",
        "attack_type": "ML Anomaly",
        "protocol": "TCP / UDP / ICMP",
        "threshold_key": "ml_confidence_threshold",
        "window_key": None,
        "default_threshold": 0.85,
        "default_window": 10,
        "severity": "High",
        "mitre_tactic": "Discovery",
        "mitre_technique": "T1046",
        "description": "ML ensemble classifier trained on NSL-KDD + UNSW-NB15 scoring live flow behavior.",
    },
]


def _get_health_score_from(types_today: set[str]) -> int:
    """Compute weighted health score in [0, 100] from distinct attack types seen today."""
    score = 100
    for attack, penalty in _HEALTH_DEDUCTIONS.items():
        if attack in types_today:
            score -= penalty
    if len(types_today & set(_HEALTH_DEDUCTIONS.keys())) >= 3:
        score -= 10
    return max(0, min(100, score))


class StatsService:
    """Aggregates live and historical statistics for the dashboard and API."""

    def __init__(
        self,
        event_repo,
        block_repo,
        state,
        whitelist_manager=None,
        config_manager=None,
    ) -> None:
        self._event_repo = event_repo
        self._block_repo = block_repo
        self._state = state
        self._whitelist_manager = whitelist_manager
        self._config_manager = config_manager
        self._lock = threading.Lock()

        self._pkt_timestamps: deque = deque()
        self._start_time: float = time.monotonic()

        self._cache_data: Optional[dict] = None
        self._cache_time: float = 0.0

    def record_packet(self) -> None:
        now = time.monotonic()
        with self._lock:
            self._pkt_timestamps.append(now)
            cutoff = now - 60
            while self._pkt_timestamps and self._pkt_timestamps[0] < cutoff:
                self._pkt_timestamps.popleft()

    def get_packets_per_second(self) -> float:
        now = time.monotonic()
        with self._lock:
            cutoff = now - 5
            recent = sum(1 for t in self._pkt_timestamps if t >= cutoff)
        return round(recent / 5, 1)

    def get_health_score(self) -> int:
        try:
            types_today = self._event_repo.get_distinct_attack_types_today()
            return _get_health_score_from(types_today)
        except Exception as exc:
            logger.error("get_health_score failed: %s", exc, exc_info=True)
            return -1

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cache_time = 0.0

    def get_live_stats(self) -> dict:
        pps = self.get_packets_per_second()
        active_blocks = len(self._block_repo.get_all_active())
        raw_today = (
            self._block_repo.count_today()
            if hasattr(self._block_repo, "count_today")
            else None
        )
        blocked_today = raw_today if isinstance(raw_today, int) else active_blocks
        alerts_today = self._event_repo.count_today()

        return {
            "packets_per_second": pps,
            "packets_processed": self._state.packets_processed,
            "active_threats": active_blocks,
            "blocked_ips": active_blocks,
            "blocked_today": blocked_today,
            "alerts_today": alerts_today,
            "monitoring": self._state.active,
            "interface": self._state.interface,
            "drops": self._get_drop_metrics(),
        }

    @staticmethod
    def _get_drop_metrics() -> dict:
        try:
            from backend.services.drop_metrics import DropMetrics
            return DropMetrics.get().snapshot()
        except Exception:
            return {}

    def get_dashboard_data(self) -> dict:
        now = time.monotonic()
        with self._lock:
            if self._cache_data is not None and now - self._cache_time < 2.0:
                return self._cache_data

        recent_events = self._event_repo.get_all(limit=20)
        active_blocks = self._block_repo.get_all_active()
        attack_counts = self._event_repo.get_attack_type_counts()
        raw_sev = (
            self._event_repo.get_severity_counts()
            if hasattr(self._event_repo, "get_severity_counts")
            else None
        )
        severity_counts = (
            raw_sev
            if isinstance(raw_sev, dict)
            else {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
        )
        raw_mitre = (
            self._event_repo.get_mitre_tactic_counts()
            if hasattr(self._event_repo, "get_mitre_tactic_counts")
            else None
        )
        mitre_counts = raw_mitre if isinstance(raw_mitre, dict) else {}
        raw_top_ips = (
            self._event_repo.get_top_source_ips(limit=8)
            if hasattr(self._event_repo, "get_top_source_ips")
            else None
        )
        top_ips = raw_top_ips if isinstance(raw_top_ips, list) else []
        raw_blocked_today = (
            self._block_repo.count_today()
            if hasattr(self._block_repo, "count_today")
            else None
        )
        blocked_today = raw_blocked_today if isinstance(raw_blocked_today, int) else len(active_blocks)

        top_attack = ""
        if attack_counts:
            top_attack = max(attack_counts, key=lambda x: x["count"])["attack_type"]

        data = {
            "monitoring": self._state.active,
            "interface": self._state.interface,
            "packets": self._state.packets_processed,
            "alerts": self._event_repo.count(),
            "alerts_today": self._event_repo.count_today(),
            "blocked_ips": len(active_blocks),
            "blocked_today": blocked_today,
            "traffic_rate": self.get_packets_per_second(),
            "top_attack": top_attack,
            "recent_events": recent_events,
            "active_blocks": active_blocks,
            "attack_type_counts": attack_counts,
            "severity_counts": severity_counts,
            "mitre_tactic_counts": mitre_counts,
            "top_source_ips": top_ips,
            "health_score": self.get_health_score(),
            "whitelist": self._get_whitelist_safe(),
        }

        with self._lock:
            self._cache_data = data
            self._cache_time = time.monotonic()

        return data

    def get_statistics(self) -> dict:
        return {
            "packets_processed": self._state.packets_processed,
            "detections": self._event_repo.count(),
            "blocks": len(self._block_repo.get_all_active()),
            "attack_type_breakdown": self._event_repo.get_attack_type_counts(),
            "severity_breakdown": (
                self._event_repo.get_severity_counts()
                if hasattr(self._event_repo, "get_severity_counts")
                else {}
            ),
        }

    def get_rule_statistics(self) -> list[dict]:
        """Return live config, metadata, and detection hit counts for all 8 rules."""
        attack_counts = {
            row["attack_type"]: row["count"]
            for row in self._event_repo.get_attack_type_counts()
        }
        rule_counts = (
            self._event_repo.get_rule_counts()
            if hasattr(self._event_repo, "get_rule_counts")
            else {}
        )

        cfg = self._config_manager
        if cfg is None:
            from backend.api.dependencies import get_config
            cfg = get_config()

        rules_enabled = (cfg.get("rules_enabled") if cfg else None) or {}
        block_duration = (cfg.get("block_duration") if cfg else None) or 120

        result: list[dict] = []
        for meta in _RULE_CATALOG:
            threshold = (
                cfg.get(meta["threshold_key"])
                if (cfg and meta["threshold_key"])
                else meta["default_threshold"]
            )
            window = (
                cfg.get(meta["window_key"])
                if (cfg and meta["window_key"])
                else meta["default_window"]
            )
            hits = rule_counts.get(meta["rule_name"], attack_counts.get(meta["attack_type"], 0))
            result.append({
                "rule_name": meta["rule_name"],
                "config_key": meta["config_key"],
                "attack_type": meta["attack_type"],
                "protocol": meta["protocol"],
                "threshold": threshold if threshold is not None else meta["default_threshold"],
                "window_seconds": window,
                "block_duration": block_duration,
                "severity": meta["severity"],
                "enabled": bool(rules_enabled.get(meta["config_key"], True)),
                "mitre_tactic": meta["mitre_tactic"],
                "mitre_technique": meta["mitre_technique"],
                "description": meta["description"],
                "count": hits,
            })
        return result

    def _get_whitelist_safe(self) -> list:
        try:
            if self._whitelist_manager is None:
                return []
            return self._whitelist_manager.get_all() or []
        except Exception as exc:
            logger.debug("_get_whitelist_safe failed: %s", exc)
            return []
