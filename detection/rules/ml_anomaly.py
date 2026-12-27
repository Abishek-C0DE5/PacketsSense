"""
MLAnomalyRule (ML_ANOMALY_001) — Real-time Machine Learning Intrusion Detector.

Evaluates live network flows using the unified ensemble classifier trained on
NSL-KDD and UNSW-NB15 (`backend/models/packetsense_ml_detector.joblib`).

Degrades safely when the model artifact or scikit-learn/joblib is absent so
PacketSense and all existing tests run cleanly with zero failures.
"""

from __future__ import annotations

import ipaddress
import logging
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

import psutil

from backend.paths import get_data_root, get_resource_root
from detection.ml.features import LIVE_FEATURE_NAMES, LiveFlowTracker
from detection.parsers.packet_decoder import Packet
from detection.rules.base_rule import BaseRule, Explanation, ThreatEvent

logger = logging.getLogger("netguard.ml_anomaly")

# Benign LAN discovery / broadcast / multicast ports that never represent external attacks
_BENIGN_DISCOVERY_PORTS = frozenset({67, 68, 137, 138, 1900, 5353, 5355})


def _get_own_ips() -> frozenset[str]:
    ips: set[str] = set()
    try:
        for addrs in psutil.net_if_addrs().values():
            for snic in addrs:
                try:
                    ips.add(str(ipaddress.ip_address(snic.address.split("%")[0])))
                except ValueError:
                    continue
    except Exception:
        pass
    return frozenset(ips)


def _is_benign_bg_ip(ip_str: str) -> bool:
    """Return True for link-local, multicast, loopback, or broadcast addresses."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return True
    return (
        addr.is_link_local
        or addr.is_multicast
        or addr.is_loopback
        or addr.is_unspecified
        or str(addr).endswith(".255")
    )


def _default_model_path() -> Path:
    """Locate packetsense_ml_detector.joblib in data root or bundled resource root."""
    candidates = [
        get_data_root() / "backend" / "models" / "packetsense_ml_detector.joblib",
        get_resource_root() / "backend" / "models" / "packetsense_ml_detector.joblib",
        Path(__file__).resolve().parent.parent.parent / "backend" / "models" / "packetsense_ml_detector.joblib",
    ]
    for p in candidates:
        if p.is_file():
            return p
    return candidates[-1]


class MLAnomalyRule(BaseRule):
    """Real-time ML flow anomaly detector trained on NSL-KDD + UNSW-NB15."""

    rule_name: str = "ML_ANOMALY_001"
    attack_type: str = "ML Anomaly"

    def __init__(
        self,
        model_path: Optional[Path] = None,
        confidence_threshold: float = 0.94,
        min_packets: int = 25,
        window_seconds: int = 10,
        eval_stride: int = 10,
    ) -> None:
        super().__init__()
        self._model_path: Path = Path(model_path) if model_path else _default_model_path()
        self._confidence_threshold: float = max(0.5, min(0.99, float(confidence_threshold)))
        self._min_packets: int = max(1, int(min_packets))
        self._window_seconds: int = max(1, int(window_seconds))
        self._eval_stride: int = max(1, int(eval_stride))

        self._tracker = LiveFlowTracker(window_seconds=self._window_seconds)
        self._bundle: Optional[dict[str, Any]] = None
        self._model_loaded: bool = False
        self._pending_event: Optional[ThreatEvent] = None
        self._own_ips: frozenset[str] = frozenset()

    @property
    def model_loaded(self) -> bool:
        return self._model_loaded

    def initialize(self) -> None:
        """Load the trained joblib model bundle if present."""
        self._tracker.reset()
        self._pending_event = None
        self._bundle = None
        self._model_loaded = False
        self._own_ips = _get_own_ips()

        if not self._model_path.is_file():
            logger.info(
                "MLAnomalyRule: model not found at '%s' — run scripts/train_ml_models.py to enable ML scoring.",
                self._model_path,
            )
            return

        try:
            import joblib  # type: ignore[import-untyped]
            bundle = joblib.load(self._model_path)
            if not isinstance(bundle, dict) or "binary_model" not in bundle:
                logger.warning("MLAnomalyRule: invalid model bundle at '%s'.", self._model_path)
                return
            self._bundle = bundle
            self._model_loaded = True
            # Respect trained optimal threshold only if stricter than caller threshold
            trained_thresh = bundle.get("recommended_threshold")
            if isinstance(trained_thresh, (int, float)):
                self._confidence_threshold = max(self._confidence_threshold, float(trained_thresh))
            logger.info(
                "MLAnomalyRule: loaded model v%s from '%s' (threshold=%.2f).",
                bundle.get("version", "1.0"),
                self._model_path,
                self._confidence_threshold,
            )
        except ImportError:
            logger.info("MLAnomalyRule: joblib/scikit-learn not installed — ML scoring disabled.")
        except Exception as exc:  # noqa: BLE001
            logger.error("MLAnomalyRule: failed to load model '%s' — %s", self._model_path, exc)

    def process_packet(self, packet: Packet) -> None:
        """Update flow state and score eligible flows with the trained ML ensemble."""
        self._pending_event = None
        if not self._model_loaded or self._bundle is None:
            return
        if packet.protocol == "ARP":
            return
        # Skip link-local (fe80::), multicast/broadcast, LAN discovery ports, and own outbound traffic
        if _is_benign_bg_ip(packet.src_ip) or _is_benign_bg_ip(packet.dst_ip):
            return
        if packet.src_ip in self._own_ips:
            return
        if packet.dst_port in _BENIGN_DISCOVERY_PORTS or packet.src_port in _BENIGN_DISCOVERY_PORTS:
            return

        vec, summary = self._tracker.update(packet)
        total_pkts = summary["total_packets"]
        if total_pkts < self._min_packets:
            return
        if (total_pkts - self._min_packets) % self._eval_stride != 0:
            return

        # Domain-shift guard: require sustained multi-connection attack behavior alongside ML score
        # so YouTube/HTTPS retries and busy hackathon/campus Wi-Fi never trigger false positives.
        has_suspicious_signal = (
            (summary["syn_error_rate"] >= 0.85 and summary["dst_bytes"] == 0 and summary["conn_count"] >= 15)
            or (summary["rej_error_rate"] >= 0.85 and summary["conn_count"] >= 15)
            or (summary["diff_srv_rate"] >= 0.80 and summary["conn_count"] >= 15)
        )
        if not has_suspicious_signal:
            return

        try:
            binary_model = self._bundle["binary_model"]
            proba_row = binary_model.predict_proba([vec])[0]
            attack_prob = float(proba_row[1]) if len(proba_row) > 1 else float(proba_row[0])
        except Exception as exc:  # noqa: BLE001
            logger.debug("MLAnomalyRule: inference error — %s", exc)
            return

        if attack_prob < self._confidence_threshold:
            return

        predicted_category = "Suspicious Flow"
        family_model = self._bundle.get("family_model")
        if family_model is not None:
            try:
                predicted_category = str(family_model.predict([vec])[0])
            except Exception:  # noqa: BLE001
                pass

        confidence_pct = max(50, min(99, int(round(attack_prob * 100))))
        if attack_prob >= 0.95:
            severity = "Critical"
        elif attack_prob >= 0.88:
            severity = "High"
        else:
            severity = "Medium"

        top_indicators = self._describe_top_indicators(summary)
        evidence = {
            "attack_probability": round(attack_prob, 4),
            "confidence_threshold": round(self._confidence_threshold, 3),
            "predicted_category": predicted_category,
            "model_version": self._bundle.get("version", "1.0"),
            "trained_datasets": self._bundle.get("datasets", ["NSL-KDD", "UNSW-NB15"]),
            "top_indicators": top_indicators,
            "flow_packets": total_pkts,
            "flow_duration_seconds": summary["duration"],
            "src_bytes": summary["src_bytes"],
            "dst_bytes": summary["dst_bytes"],
            "recent_connections": summary["conn_count"],
            "diff_srv_rate": summary["diff_srv_rate"],
            "syn_error_rate": summary["syn_error_rate"],
            "feature_vector": {
                name: round(val, 4) for name, val in zip(LIVE_FEATURE_NAMES, vec)
            },
        }

        self._pending_event = self._build_event(
            packet=packet,
            summary=summary,
            vec=vec,
            attack_prob=attack_prob,
            predicted_category=predicted_category,
            confidence_pct=confidence_pct,
            severity=severity,
            evidence=evidence,
        )

    def _build_event(
        self,
        *,
        packet: Packet,
        summary: dict,
        vec: list[float],
        attack_prob: float,
        predicted_category: str,
        confidence_pct: int,
        severity: str,
        evidence: dict,
    ) -> ThreatEvent:
        return ThreatEvent(
            event_id=str(uuid.uuid4()),
            timestamp=packet.timestamp or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            attack_type=self.attack_type,
            source_ip=summary["src_ip"],
            destination_ip=summary["dst_ip"],
            source_port=packet.src_port,
            destination_port=summary["dst_port"],
            protocol=summary["protocol"],
            rule_name=self.rule_name,
            severity=severity,
            confidence=confidence_pct,
            packet_count=summary["total_packets"],
            evidence=evidence,
        )

    def evaluate(self) -> Optional[ThreatEvent]:
        event = self._pending_event
        self._pending_event = None
        return event

    def generate_event(self) -> ThreatEvent:
        """Return the last generated ThreatEvent or a default anomaly event."""
        if self._pending_event is not None:
            return self._pending_event
        return ThreatEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            attack_type=self.attack_type,
            source_ip="0.0.0.0",
            destination_ip=None,
            source_port=None,
            destination_port=None,
            protocol="TCP",
            rule_name=self.rule_name,
            severity="Medium",
            confidence=int(round(self._confidence_threshold * 100)),
            packet_count=0,
            evidence={},
        )

    def explain(self, event: ThreatEvent) -> Explanation:
        """Generate a human-readable Explanation for an MLAnomalyRule ThreatEvent."""
        ev = event.evidence if isinstance(event.evidence, dict) else {}
        category = ev.get("predicted_category", "Suspicious Flow")
        prob = ev.get("attack_probability")
        prob_str = f"{float(prob) * 100:.0f}%" if isinstance(prob, (int, float)) else f"{event.confidence}%"
        indicators = ev.get("top_indicators") or []
        detail = "; ".join(str(x) for x in indicators[:2]) if indicators else "anomalous flow behavior"
        action = "Blocked." if event.blocked else "Monitored — not blocked."
        return Explanation(
            attack_name=event.attack_type,
            rule_triggered=event.rule_name,
            plain_english_text=(
                f"ML detector classified traffic from {event.source_ip} as {category} "
                f"({prob_str} confidence: {detail}). {action}"
            ),
            evidence=ev,
            confidence_score=max(0, min(100, int(event.confidence))),
            severity=event.severity,
            recommendation=(
                "Inspect the flow evidence and top anomaly indicators; "
                "block or rate-limit the source IP if the behavior is unauthorized."
            ),
        )

    def cleanup(self) -> None:
        self._tracker.reset()
        self._pending_event = None

    @staticmethod
    def _describe_top_indicators(summary: dict) -> list[str]:
        indicators: list[str] = []
        if summary["syn_error_rate"] >= 0.5:
            indicators.append(f"high SYN half-open ratio ({summary['syn_error_rate']:.0%})")
        if summary["rej_error_rate"] >= 0.4:
            indicators.append(f"elevated rejected/reset ratio ({summary['rej_error_rate']:.0%})")
        if summary["diff_srv_rate"] >= 0.5 and summary["conn_count"] >= 4:
            indicators.append(
                f"multi-service probing ({summary['conn_count']} connections, "
                f"{summary['diff_srv_rate']:.0%} distinct services)"
            )
        if summary["src_bytes"] > 0 and summary["dst_bytes"] == 0 and summary["total_packets"] >= 5:
            indicators.append(f"one-way traffic burst ({summary['src_bytes']} bytes sent, 0 returned)")
        if not indicators:
            indicators.append(
                f"anomalous {summary['protocol']} flow profile "
                f"({summary['total_packets']} pkts, {summary['src_bytes']}B/{summary['dst_bytes']}B)"
            )
        return indicators
