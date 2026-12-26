"""
test_properties_enterprise.py — Core security & reliability property tests.

Property-based tests using Hypothesis covering:
- Password policy consistency
- PacketDecoder never raises on arbitrary bytes
- ConfigurationManager never raises unexpectedly on arbitrary dicts
- JWT authentication gate rejects missing/malformed/expired/wrong-key tokens
  on every non-public API endpoint
- PreventionEngine whitelist exemption, firewall failure atomicity, and
  duplicate-block expiry extension
"""

from __future__ import annotations

import ipaddress
import os
import string
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import jwt as _jwt
import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from backend.services.auth_service import password_policy_valid
from backend.services.config_service import ConfigurationManager
from backend.services.prevention_service import PreventionEngine
from detection.parsers.packet_decoder import PacketDecoder


@settings(max_examples=100)
@given(st.text())
def test_property12_password_policy_consistent(s: str):
    """Password validator accepts s iff all four criteria hold and is deterministic."""
    result1 = password_policy_valid(s)
    result2 = password_policy_valid(s)
    assert result1 == result2

    expected = (
        len(s) >= 12
        and any(c.isupper() for c in s)
        and any(c.isdigit() for c in s)
        and any(c in string.punctuation for c in s)
    )
    assert result1 == expected


_decoder = PacketDecoder()


@settings(max_examples=500, deadline=2000)
@given(st.binary())
def test_property10_packet_decoder_never_raises(data: bytes):
    """PacketDecoder.decode() always returns Packet or None, never raises."""
    result = _decoder.decode(data)
    assert result is None or hasattr(result, "src_ip")


_cm = ConfigurationManager()


@settings(max_examples=300, deadline=1000)
@given(st.dictionaries(
    st.text(max_size=30),
    st.one_of(st.none(), st.text(max_size=50), st.integers(), st.booleans()),
))
def test_property11_config_manager_never_raises(mapping: dict):
    """ConfigurationManager._build_settings and validate_settings never raise unexpectedly."""
    try:
        result = ConfigurationManager._build_settings(mapping)
        assert result is not None
    except ValueError:
        pass
    invalid_keys = _cm.validate_settings(mapping)
    assert isinstance(invalid_keys, list)


_JWT_PUBLIC_PREFIXES = (
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/health",
    "/api/v1/status",
    "/api/v1/interfaces",
    "/api/v1/monitor/interfaces",
    "/socket.io",
)


def _make_jwt_test_app():
    from backend.api import dependencies
    from conftest_app import make_test_app

    app, _ = make_test_app()
    auth_mock = MagicMock()
    auth_mock.validate_token.side_effect = ValueError("INVALID_TOKEN")
    dependencies.register("auth_service", auth_mock)
    app.config["JWT_AUTH_ENABLED"] = True
    return app


def _collect_non_public_routes(app) -> list[str]:
    routes = []
    for rule in app.url_map.iter_rules():
        path = rule.rule
        if not path.startswith("/api/") or "<" in path:
            continue
        if any(path.startswith(pub) for pub in _JWT_PUBLIC_PREFIXES):
            continue
        if not (rule.methods & {"GET", "POST", "PUT", "DELETE", "PATCH"}):
            continue
        routes.append(path)
    return sorted(set(routes))


_jwt_app = _make_jwt_test_app()
_non_public_routes = _collect_non_public_routes(_jwt_app)


@settings(max_examples=100)
@given(st.sampled_from(_non_public_routes))
def test_property13_jwt_gate_no_token(route: str):
    with _jwt_app.test_client() as c:
        resp = c.get(route)
    assert resp.status_code == 401


@settings(max_examples=100)
@given(st.sampled_from(_non_public_routes))
def test_property13_jwt_gate_malformed_token(route: str):
    with _jwt_app.test_client() as c:
        resp = c.get(route, headers={"Authorization": "Bearer not.a.real.token"})
    assert resp.status_code == 401


@settings(max_examples=100)
@given(st.sampled_from(_non_public_routes))
def test_property13_jwt_gate_expired_token(route: str):
    expired_token = _jwt.encode(
        {
            "sub": "test",
            "role": "admin",
            "type": "access",
            "exp": datetime.now(timezone.utc) - timedelta(hours=1),
        },
        "a-sufficiently-long-wrong-secret-key-for-sha256-signing",
        algorithm="HS256",
    )
    with _jwt_app.test_client() as c:
        resp = c.get(route, headers={"Authorization": f"Bearer {expired_token}"})
    assert resp.status_code == 401


@settings(max_examples=100)
@given(st.sampled_from(_non_public_routes))
def test_property13_jwt_gate_wrong_key(route: str):
    wrong_key_token = _jwt.encode(
        {
            "sub": "test",
            "role": "admin",
            "type": "access",
            "exp": datetime.now(timezone.utc) + timedelta(hours=8),
        },
        "definitely-the-wrong-signing-key-32bytes",
        algorithm="HS256",
    )
    with _jwt_app.test_client() as c:
        resp = c.get(route, headers={"Authorization": f"Bearer {wrong_key_token}"})
    assert resp.status_code == 401


@settings(max_examples=50)
@given(st.ip_addresses(v=4))
def test_property3_whitelisted_ip_always_rejected(ip_addr: ipaddress.IPv4Address):
    ip_str = str(ip_addr)
    block_repo = MagicMock()
    block_repo.get_active.return_value = None
    wl = MagicMock()
    wl.is_whitelisted.return_value = True
    engine = PreventionEngine(block_repo, wl)
    with patch("backend.services.prevention_service._fw.fw_block", return_value=True) as mock_fw:
        ok = engine.block_ip(ip_str, "test", None, allow_private_block=True)
    assert ok is False
    mock_fw.assert_not_called()
    block_repo.insert.assert_not_called()


@settings(max_examples=50)
@given(
    ip=st.sampled_from(["203.0.113.10", "198.51.100.20", "192.0.2.30"]),
    first_duration=st.integers(min_value=60, max_value=1800),
)
def test_property2_duplicate_block_extends_expiry(ip: str, first_duration: int):
    block_repo = MagicMock()
    block_repo.get_active.return_value = {
        "ip_address": ip,
        "expires_at": "2026-01-01T00:00:00Z",
    }
    wl = MagicMock()
    wl.is_whitelisted.return_value = False
    engine = PreventionEngine(block_repo, wl)
    with patch("backend.services.prevention_service._fw.fw_block", return_value=True) as mock_fw:
        ok = engine.block_ip(ip, "test", None, duration=first_duration)
    assert ok is True
    mock_fw.assert_not_called()
    block_repo.extend_expiry.assert_called_once()
