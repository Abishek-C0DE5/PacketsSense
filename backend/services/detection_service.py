"""Detection engine — evaluates all enabled rules on every captured packet."""

from __future__ import annotations

import logging
import queue
import threading
import time
from typing import Callable, Optional

from detection.parsers.packet_decoder import Packet
from detection.rules.arp_spoof import ArpSpoofRule
from detection.rules.base_rule import BaseRule, ThreatEvent
from detection.rules.brute_force import BruteForceRule
from detection.rules.dns_tunnel import DnsTunnelRule
from detection.rules.icmp_flood import IcmpFloodRule
from detection.rules.ml_anomaly import MLAnomalyRule
from detection.rules.port_scan import PortScanRule
from detection.rules.slow_http import SlowHttpRule
from detection.rules.sql_injection import SqlInjectionRule
from detection.rules.syn_flood import SynFloodRule

logger = logging.getLogger("netguard.detection_engine")

_SEVERITY_ORDER: dict[str, int] = {"Low": 0, "Medium": 1, "High": 2, "Critical": 3}
_STOP_SENTINEL = object()


class DetectionEngine:
    """
    Evaluates all enabled detection rules on every packet in Detection_Thread.

    Enforces a 10-second cooldown per (source_ip, rule_name) pair, allowing
    escalation to higher severity within the window. On an uncaught rule
    exception, that rule is disabled for the session and all other rules continue.
    """

    COOLDOWN_SECONDS: int = 10

    _MITRE_MAP: dict[str, dict[str, str]] = {
        "SYN_FLOOD_001": {"tactic": "Impact", "technique": "T1499"},
        "PORT_SCAN_001": {"tactic": "Reconnaissance", "technique": "T1595"},
        "SQL_INJECTION_001": {"tactic": "Initial Access", "technique": "T1190"},
        "BRUTE_FORCE_001": {"tactic": "Credential Access", "technique": "T1110"},
        "ARP_SPOOF_001": {"tactic": "Credential Access", "technique": "T1557"},
        "ICMP_FLOOD_001": {"tactic": "Impact", "technique": "T1498"},
        "SLOW_HTTP_001": {"tactic": "Impact", "technique": "T1499"},
        "DNS_TUNNEL_001": {"tactic": "Command and Control", "technique": "T1071.004"},
        "ML_ANOMALY_001": {"tactic": "Discovery", "technique": "T1046"},
        "ML Anomaly": {"tactic": "Discovery", "technique": "T1046"},
        "ml_anomaly": {"tactic": "Discovery", "technique": "T1046"},
        "syn_flood": {"tactic": "Impact", "technique": "T1499"},
        "port_scan": {"tactic": "Reconnaissance", "technique": "T1595"},
        "sql_injection": {"tactic": "Initial Access", "technique": "T1190"},
        "brute_force": {"tactic": "Credential Access", "technique": "T1110"},
        "arp_spoof": {"tactic": "Credential Access", "technique": "T1557"},
        "icmp_flood": {"tactic": "Impact", "technique": "T1498"},
        "slow_http": {"tactic": "Impact", "technique": "T1499"},
        "dns_tunnel": {"tactic": "Command and Control", "technique": "T1071.004"},
        "xss": {"tactic": "Initial Access", "technique": "T1189"},
        "dns_amplification": {"tactic": "Impact", "technique": "T1498"},
        "http_flood": {"tactic": "Impact", "technique": "T1499"},
        "ssh_attack": {"tactic": "Lateral Movement", "technique": "T1021"},
        "data_exfiltration": {"tactic": "Exfiltration", "technique": "T1041"},
        "malware_beacon": {"tactic": "Command and Control", "technique": "T1071"},
        "SYN Flood": {"tactic": "Impact", "technique": "T1499"},
        "Port Scan": {"tactic": "Reconnaissance", "technique": "T1595"},
        "SQL Injection": {"tactic": "Initial Access", "technique": "T1190"},
        "Brute Force": {"tactic": "Credential Access", "technique": "T1110"},
        "ARP Spoofing": {"tactic": "Credential Access", "technique": "T1557"},
        "ICMP Flood": {"tactic": "Impact", "technique": "T1498"},
        "Slow HTTP": {"tactic": "Impact", "technique": "T1499"},
        "DNS Tunneling": {"tactic": "Command and Control", "technique": "T1071.004"},
    }

    def __init__(
        self,
        packet_queue: queue.Queue,
        on_event: Optional[Callable[[ThreatEvent], None]] = None,
        config_manager=None,
    ) -> None:
        self._packet_queue = packet_queue
        self._on_event = on_event
        self._config_manager = config_manager

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.RLock()
        self._rules: list[BaseRule] = []
        self._cooldown: dict[tuple[str, str], tuple[str, float]] = {}
        self._disabled_rules: set[str] = set()
        self._socketio_emit = None

    def start(self) -> None:
        """Initialise detection rules and start the Detection_Thread."""
        if self._thread and self._thread.is_alive():
            logger.warning("DetectionEngine is already running.")
            return

        with self._lock:
            self._rules = self._build_rules()
            self._disabled_rules.clear()
            for rule in self._rules:
                try:
                    rule.initialize()
                except Exception as exc:  # noqa: BLE001
                    logger.error("DetectionEngine: rule %s failed initialize() — %s", rule.rule_name, exc)
                    self._disabled_rules.add(rule.rule_name)

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._detection_loop,
            name="Detection_Thread",
            daemon=True,
        )
        self._thread.start()
        logger.info("DetectionEngine started with %d rules.", len(self._rules))

    def stop(self) -> None:
        """Signal the Detection_Thread to stop and wait for it to exit."""
        if self._thread and self._thread.is_alive():
            self._packet_queue.put(_STOP_SENTINEL)
            self._stop_event.set()
            self._thread.join(timeout=5.0)
            self._thread = None

        with self._lock:
            for rule in self._rules:
                try:
                    rule.cleanup()
                except Exception as exc:  # noqa: BLE001
                    logger.debug("Rule %s cleanup error: %s", rule.rule_name, exc)

        logger.info("DetectionEngine stopped.")

    def reload_rules(self) -> None:
        """Rebuild and re-initialise all rules using current configuration values."""
        with self._lock:
            for rule in self._rules:
                try:
                    rule.cleanup()
                except Exception:
                    pass

            self._rules = self._build_rules()
            self._disabled_rules.clear()
            for rule in self._rules:
                try:
                    rule.initialize()
                except Exception as exc:  # noqa: BLE001
                    logger.error("DetectionEngine.reload_rules: %s failed initialize — %s", rule.rule_name, exc)
                    self._disabled_rules.add(rule.rule_name)

        logger.info("DetectionEngine rules reloaded (%d active).", len(self.active_rule_names))

    def _detection_loop(self) -> None:
        """Consume packets from packet_queue and evaluate all enabled rules."""
        logger.debug("Detection_Thread: started.")
        while not self._stop_event.is_set():
            try:
                item = self._packet_queue.get(timeout=1.0)
            except queue.Empty:
                continue

            if item is _STOP_SENTINEL:
                break

            if not isinstance(item, Packet):
                continue

            q_size = self._packet_queue.qsize()
            if q_size >= 8000:
                logger.warning("DetectionEngine: queue pressure (%d/10000 slots)", q_size)

            self._dispatch(item)

        logger.debug("Detection_Thread: stopped.")

    def _dispatch(self, packet: Packet) -> None:
        """Run all enabled rules on a single packet. Never raises."""
        now_mono = time.monotonic()
        if len(self._cooldown) > 1024:
            self._cooldown = {
                k: v for k, v in self._cooldown.items()
                if now_mono - v[1] < self.COOLDOWN_SECONDS
            }

        with self._lock:
            rules_snapshot = list(self._rules)

        for rule in rules_snapshot:
            if not rule.enabled or rule.rule_name in self._disabled_rules:
                continue
            try:
                rule.process_packet(packet)
                event = rule.evaluate()
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "DetectionEngine: rule %s raised %s — disabling for this session. %s",
                    rule.rule_name,
                    type(exc).__name__,
                    exc,
                    exc_info=True,
                )
                self._disabled_rules.add(rule.rule_name)
                continue

            if event is None or not self._should_emit(event):
                continue

            self._cooldown[(event.source_ip, event.rule_name)] = (event.severity, time.monotonic())
            event = self.annotate_mitre(event)

            if self._on_event:
                try:
                    self._on_event(event)
                except Exception as exc:  # noqa: BLE001
                    logger.error(
                        "DetectionEngine: on_event callback raised %s: %s",
                        type(exc).__name__,
                        exc,
                    )

    def _should_emit(self, event: ThreatEvent) -> bool:
        """Return True if the event passes the cooldown gate (or escalates severity)."""
        key = (event.source_ip, event.rule_name)
        if key not in self._cooldown:
            return True
        prev_severity, prev_time = self._cooldown[key]
        if time.monotonic() - prev_time >= self.COOLDOWN_SECONDS:
            return True
        return _SEVERITY_ORDER.get(event.severity, 0) > _SEVERITY_ORDER.get(prev_severity, 0)

    def _build_rules(self) -> list[BaseRule]:
        """Build all 8 rule instances from current configuration."""
        cfg = self._config_manager

        def _get(key: str, default):
            if cfg is not None:
                val = cfg.get(key)
                return val if val is not None else default
            return default

        rules_enabled = _get("rules_enabled", {}) or {}
        rules: list[BaseRule] = []

        syn_rule = SynFloodRule(
            threshold=_get("syn_flood_threshold", 100),
            window_seconds=_get("syn_flood_window", 3),
        )
        syn_rule.enabled = bool(rules_enabled.get("syn_flood", True))
        rules.append(syn_rule)

        scan_rule = PortScanRule(
            threshold=_get("port_scan_threshold", 20),
            window_seconds=_get("port_scan_window", 10),
        )
        scan_rule.enabled = bool(rules_enabled.get("port_scan", True))
        rules.append(scan_rule)

        sqli_rule = SqlInjectionRule()
        sqli_rule.enabled = bool(rules_enabled.get("sql_injection", True))
        rules.append(sqli_rule)

        bf_rule = BruteForceRule(
            threshold=_get("brute_force_threshold", 10),
            window_seconds=_get("brute_force_window", 60),
        )
        bf_rule.enabled = bool(rules_enabled.get("brute_force", True))
        rules.append(bf_rule)

        arp_rule = ArpSpoofRule()
        arp_rule.enabled = bool(rules_enabled.get("arp_spoof", True))
        rules.append(arp_rule)

        icmp_rule = IcmpFloodRule(
            threshold=_get("icmp_flood_threshold", 100),
            window_seconds=_get("icmp_flood_window", 3),
        )
        icmp_rule.enabled = bool(rules_enabled.get("icmp_flood", True))
        rules.append(icmp_rule)

        slow_http_rule = SlowHttpRule(
            threshold=_get("slow_http_threshold", 10),
            connection_timeout=_get("slow_http_window", 10),
        )
        slow_http_rule.enabled = bool(rules_enabled.get("slow_http", True))
        rules.append(slow_http_rule)

        dns_tunnel_rule = DnsTunnelRule(
            window_seconds=_get("dns_tunnel_window", 60),
            label_max_len=_get("dns_tunnel_label_max_len", 50),
            txt_rate_threshold=_get("dns_tunnel_txt_rate_threshold", 5),
            entropy_threshold=_get("dns_tunnel_entropy_threshold", 3.5),
        )
        dns_tunnel_rule.enabled = bool(rules_enabled.get("dns_tunnel", True))
        rules.append(dns_tunnel_rule)

        ml_rule = MLAnomalyRule(
            confidence_threshold=_get("ml_confidence_threshold", 0.85),
        )
        ml_rule.enabled = bool(rules_enabled.get("ml_anomaly", True))
        rules.append(ml_rule)

        return rules

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def active_rule_names(self) -> list[str]:
        with self._lock:
            return [r.rule_name for r in self._rules if r.enabled and r.rule_name not in self._disabled_rules]

    @property
    def disabled_rule_names(self) -> list[str]:
        with self._lock:
            return list(self._disabled_rules)

    def annotate_mitre(self, event: ThreatEvent) -> ThreatEvent:
        """Annotate event with MITRE ATT&CK tactic and technique. Mutates and returns event."""
        entry = self._MITRE_MAP.get(event.rule_name) or self._MITRE_MAP.get(event.attack_type)
        tactic = entry["tactic"] if entry else "Unknown"
        technique = entry["technique"] if entry else "Unknown"
        event.mitre_tactic = tactic
        event.mitre_technique = technique
        if isinstance(event.evidence, dict):
            event.evidence["mitre_tactic"] = tactic
            event.evidence["mitre_technique"] = technique
        return event
