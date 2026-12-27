"""
Unit tests for PacketSense ML feature extraction, MLAnomalyRule, and ExplainabilityEngine integration.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import MagicMock

from backend.services.explain_service import ExplainabilityEngine
from detection.ml.features import (
    LIVE_FEATURE_NAMES,
    LiveFlowTracker,
    map_nsl_attack_family,
    map_unsw_attack_family,
)
from detection.parsers.packet_decoder import Packet
from detection.rules.ml_anomaly import MLAnomalyRule


def _ts() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pkt(**kwargs) -> Packet:
    defaults = dict(
        src_ip="203.0.113.42",
        dst_ip="192.168.1.10",
        src_port=51000,
        dst_port=22,
        protocol="TCP",
        flags="S",
        timestamp=_ts(),
        length=64,
        payload=None,
    )
    defaults.update(kwargs)
    return Packet(**defaults)


def test_live_flow_tracker_returns_14_canonical_features():
    tracker = LiveFlowTracker(window_seconds=10)
    vec, summary = tracker.update(_pkt(dst_port=22, flags="S"), now=100.0)
    assert len(vec) == len(LIVE_FEATURE_NAMES) == 14
    assert summary["total_packets"] == 1
    assert summary["syn_error_rate"] == 1.0

    # Reverse packet completes bidirectional flow
    vec2, summary2 = tracker.update(
        _pkt(src_ip="192.168.1.10", dst_ip="203.0.113.42", src_port=22, dst_port=51000, flags="SA", length=120),
        now=100.2,
    )
    assert len(vec2) == 14
    assert summary2["total_packets"] == 2
    assert summary2["dst_bytes"] == 120
    assert summary2["syn_error_rate"] == 0.0


def test_attack_family_mappings():
    assert map_nsl_attack_family("normal") == "Normal"
    assert map_nsl_attack_family("neptune") == "DoS / Flood"
    assert map_nsl_attack_family("portsweep") == "Reconnaissance / Probe"
    assert map_nsl_attack_family("guess_passwd") == "Brute Force / Access"
    assert map_unsw_attack_family("Normal") == "Normal"
    assert map_unsw_attack_family("Reconnaissance") == "Reconnaissance / Probe"
    assert map_unsw_attack_family("Exploits") == "Exploit / Backdoor"


def test_ml_rule_gracefully_handles_missing_model(tmp_path: Path):
    rule = MLAnomalyRule(model_path=tmp_path / "does_not_exist.joblib")
    rule.initialize()
    assert rule.model_loaded is False
    for _ in range(10):
        rule.process_packet(_pkt())
        assert rule.evaluate() is None


def test_ml_rule_emits_explained_threat_event_with_loaded_model():
    rule = MLAnomalyRule(confidence_threshold=0.85, min_packets=5, eval_stride=5)
    mock_bin = MagicMock()
    mock_bin.predict_proba.return_value = [[0.04, 0.96]]
    mock_fam = MagicMock()
    mock_fam.predict.return_value = ["Reconnaissance / Probe"]
    rule._bundle = {
        "version": "1.0.0",
        "datasets": ["NSL-KDD", "UNSW-NB15"],
        "binary_model": mock_bin,
        "family_model": mock_fam,
    }
    rule._model_loaded = True

    event = None
    # Simulate 15 rapid SYN probes to distinct ports from an external attacker
    for port in range(1000, 1015):
        rule.process_packet(_pkt(dst_port=port, flags="S"))
        ev = rule.evaluate()
        if ev is not None:
            event = ev
    for _ in range(5):
        rule.process_packet(_pkt(dst_port=22, flags="S"))
        ev = rule.evaluate()
        if ev is not None:
            event = ev

    assert event is not None
    assert event.rule_name == "ML_ANOMALY_001"
    assert event.attack_type == "ML Anomaly"
    assert event.severity == "Critical"
    assert event.confidence == 96
    assert event.evidence["predicted_category"] == "Reconnaissance / Probe"

    explanation = ExplainabilityEngine().explain(event)
    assert "Reconnaissance / Probe" in explanation.plain_english_text
    assert "96%" in explanation.plain_english_text
    assert explanation.recommendation
