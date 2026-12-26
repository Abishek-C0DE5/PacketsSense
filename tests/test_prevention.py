"""
test_prevention.py — Unit tests for PreventionEngine (cross-platform firewall).

Tests block/unblock via firewall abstraction, whitelist bypass, duplicate
block extension, firewall failure, startup block restoration, and privilege check.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from unittest.mock import MagicMock, patch

import pytest

from backend.services.prevention_service import PreventionEngine
from conftest import make_threat_event
from detection.rules.base_rule import Explanation


@pytest.fixture
def mock_block_repo():
    repo = MagicMock()
    repo.get_active.return_value = None
    repo.get_all_active.return_value = []
    repo.insert.return_value = True
    repo.set_inactive.return_value = True
    repo.extend_expiry.return_value = True
    return repo


@pytest.fixture
def mock_whitelist():
    wl = MagicMock()
    wl.is_whitelisted.return_value = False
    return wl


@pytest.fixture
def mock_log_engine():
    return MagicMock()


@pytest.fixture
def mock_emit():
    return MagicMock()


@pytest.fixture
def engine(mock_block_repo, mock_whitelist, mock_log_engine, mock_emit):
    return PreventionEngine(
        block_repo=mock_block_repo,
        whitelist_manager=mock_whitelist,
        log_engine=mock_log_engine,
        block_duration=120,
        socketio_emit=mock_emit,
    )


def _make_explanation():
    return Explanation(
        attack_name="SYN Flood",
        rule_triggered="SYN_FLOOD_001",
        plain_english_text="Test explanation.",
        evidence={},
        confidence_score=85,
        severity="High",
        recommendation="Block immediately.",
    )


class TestBlockIP:

    @patch("backend.services.prevention_service._fw.fw_block", return_value=True)
    def test_block_ip_success(self, mock_fw_block, engine, mock_block_repo):
        result = engine.block_ip("10.0.0.5", "SYN Flood", "evt-001", allow_private_block=True)
        assert result is True
        mock_fw_block.assert_called_once_with("10.0.0.5")
        mock_block_repo.insert.assert_called_once()
        record = mock_block_repo.insert.call_args[0][0]
        assert record["ip_address"] == "10.0.0.5"
        assert record["reason"] == "SYN Flood"

    @patch("backend.services.prevention_service._fw.fw_block", return_value=True)
    def test_block_ip_emits_socketio(self, mock_fw_block, engine, mock_emit):
        engine.block_ip("10.0.0.5", "SYN Flood", "evt-001", allow_private_block=True)
        mock_emit.assert_called_once()
        event_name, data = mock_emit.call_args[0]
        assert event_name == "ip_blocked"
        assert data["ip"] == "10.0.0.5"


class TestUnblockIP:

    @patch("backend.services.prevention_service._fw.fw_unblock", return_value=True)
    def test_unblock_ip_success(self, mock_fw_unblock, engine, mock_block_repo):
        result = engine.unblock_ip("10.0.0.5")
        assert result is True
        mock_fw_unblock.assert_called_once_with("10.0.0.5")
        mock_block_repo.set_inactive.assert_called_once_with("10.0.0.5")


class TestWhitelistBypass:

    @patch("backend.services.prevention_service._fw.fw_block", return_value=True)
    def test_whitelisted_ip_not_blocked(self, mock_fw_block, engine, mock_whitelist, mock_block_repo):
        mock_whitelist.is_whitelisted.return_value = True
        event = make_threat_event(source_ip="192.168.1.1")
        result = engine.handle_event(event, _make_explanation())
        assert result is False
        mock_fw_block.assert_not_called()
        mock_block_repo.insert.assert_not_called()

    @patch("backend.services.prevention_service._fw.fw_block", return_value=True)
    def test_non_whitelisted_ip_blocked(self, mock_fw_block, engine, mock_whitelist):
        mock_whitelist.is_whitelisted.return_value = False
        event = make_threat_event(source_ip="203.0.113.5")
        result = engine.handle_event(event, _make_explanation())
        assert result is True
        mock_fw_block.assert_called_once_with("203.0.113.5")


class TestDuplicateBlock:

    @patch("backend.services.prevention_service._fw.fw_block", return_value=True)
    def test_duplicate_extends_expiry(self, mock_fw_block, engine, mock_block_repo):
        mock_block_repo.get_active.return_value = {
            "ip_address": "10.0.0.5",
            "expires_at": "2026-07-29T12:00:00Z",
        }
        result = engine.block_ip("10.0.0.5", "SYN Flood", "evt-002", allow_private_block=True)
        assert result is True
        mock_block_repo.extend_expiry.assert_called_once()
        mock_fw_block.assert_not_called()
        mock_block_repo.insert.assert_not_called()


class TestFirewallFailure:

    @patch("backend.services.prevention_service._fw.fw_block", return_value=False)
    def test_block_returns_false_on_failure(self, mock_fw_block, engine):
        result = engine.block_ip("10.0.0.5", "SYN Flood", "evt-003", allow_private_block=True)
        assert result is False

    @patch("backend.services.prevention_service._fw.fw_unblock", return_value=False)
    def test_unblock_returns_false_on_failure(self, mock_fw_unblock, engine, mock_block_repo):
        result = engine.unblock_ip("10.0.0.5")
        assert result is False
        mock_block_repo.set_inactive.assert_called_once()


class TestPrivilegeCheck:

    @patch("backend.services.prevention_service._fw.fw_check", return_value=True)
    def test_verify_privileges_passes(self, mock_fw_check, engine):
        engine.verify_privileges()
        assert engine.firewall_available is True

    @patch("backend.services.prevention_service._fw.fw_check", return_value=False)
    def test_verify_privileges_raises_on_failure(self, mock_fw_check, engine):
        with pytest.raises(RuntimeError, match="insufficient privileges"):
            engine.verify_privileges()
        assert engine.firewall_available is False


class TestStartupRestore:

    @patch("backend.services.prevention_service._fw.fw_block", return_value=True)
    def test_restore_on_startup_reapplies_active_blocks(self, mock_fw_block, engine, mock_block_repo):
        mock_block_repo.get_all_active.return_value = [
            {"ip_address": "203.0.113.10", "expires_at": "2099-01-01T00:00:00Z"},
            {"ip_address": "203.0.113.11", "expires_at": "2020-01-01T00:00:00Z"},
        ]
        restored = engine.restore_on_startup()
        assert restored == 1
        mock_fw_block.assert_called_once_with("203.0.113.10")
        mock_block_repo.set_inactive.assert_called_once_with("203.0.113.11")


class TestBlockDuration:

    def test_set_block_duration(self, engine):
        engine.set_block_duration(300)
        assert engine._block_duration == 300

    def test_set_block_duration_clamped_low(self, engine):
        engine.set_block_duration(0)
        assert engine._block_duration >= 1

    def test_set_block_duration_clamped_high(self, engine):
        engine.set_block_duration(99999)
        assert engine._block_duration <= 3600
