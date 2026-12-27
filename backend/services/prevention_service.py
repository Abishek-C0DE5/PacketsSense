"""Prevention engine — blocks confirmed attackers via the platform firewall."""

from __future__ import annotations

import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Optional

import psutil

from backend.services import firewall as _fw
from detection.rules.base_rule import Explanation, ThreatEvent

logger = logging.getLogger("netguard.prevention_engine")

_PRIVATE_NETS: list = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


_ALWAYS_PROTECTED_NETS: list = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
]


def _is_always_protected(ip: str) -> tuple[bool, str]:
    """Return (True, range_name) for loopback/link-local/multicast (never blockable)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False, ""
    for net in _ALWAYS_PROTECTED_NETS:
        if addr in net:
            return True, str(net)
    return False, ""


def _is_private(ip: str) -> tuple[bool, str]:
    """Return (True, range_name) if ip is in a protected range, else (False, '')."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False, ""
    for net in _PRIVATE_NETS:
        if addr in net:
            return True, str(net)
    return False, ""


def _is_own_address(ip: str) -> bool:
    """Return True if ip matches any address on this host's network interfaces."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    try:
        for iface_addrs in psutil.net_if_addrs().values():
            for snic in iface_addrs:
                try:
                    if ipaddress.ip_address(snic.address) == addr:
                        return True
                except ValueError:
                    continue
    except Exception:
        pass
    return False


class PreventionEngine:
    """
    Blocks and unblocks IPs via the platform firewall
    (iptables/ip6tables on Linux, netsh advfirewall on Windows).

    Enforces whitelist exemptions, private/own-IP safety guards, duplicate-block
    expiry extension, and startup restoration of active DB blocks.
    """

    def __init__(
        self,
        block_repo,
        whitelist_manager,
        log_engine=None,
        block_duration: int = 120,
        socketio_emit=None,
    ) -> None:
        self._block_repo = block_repo
        self._whitelist_manager = whitelist_manager
        self._log_engine = log_engine
        self._block_duration = block_duration
        self._socketio_emit = socketio_emit
        self._firewall_available = False

    @property
    def firewall_available(self) -> bool:
        return self._firewall_available

    def verify_privileges(self) -> None:
        """Raise RuntimeError if the process cannot execute platform firewall commands."""
        ok = _fw.fw_check()
        self._firewall_available = bool(ok)
        if not ok:
            msg = (
                "PreventionEngine: insufficient privileges to execute firewall commands. "
                "On Linux run with sudo or grant CAP_NET_ADMIN; "
                "on Windows run as Administrator."
            )
            logger.critical(msg)
            raise RuntimeError(msg)
        logger.info("PreventionEngine: firewall privilege check passed.")

    def restore_on_startup(self) -> int:
        """Re-apply active non-expired DB blocks to the OS firewall at startup."""
        restored = 0
        now_iso = _utc_now()
        try:
            active_blocks = self._block_repo.get_all_active()
        except Exception as exc:  # noqa: BLE001
            logger.error("PreventionEngine.restore_on_startup: DB query failed — %s", exc)
            return 0

        for blk in active_blocks:
            ip = blk.get("ip_address", "")
            expires_at = blk.get("expires_at", "")
            if expires_at and expires_at <= now_iso:
                self._block_repo.set_inactive(ip)
                continue
            if self._apply_fw_block(ip):
                restored += 1
        if restored:
            logger.info("PreventionEngine: restored %d active firewall block(s) on startup.", restored)
        return restored

    def _apply_fw_block(self, ip: str) -> bool:
        return _fw.fw_block(ip)

    def _apply_fw_unblock(self, ip: str) -> bool:
        return _fw.fw_unblock(ip)

    def handle_event(self, event: ThreatEvent, explanation: Optional[Explanation] = None) -> bool:
        """Block the attacker IP unless it is whitelisted. Returns True if blocked."""
        ip = event.source_ip
        if self._whitelist_manager and self._whitelist_manager.is_whitelisted(ip):
            logger.info("PreventionEngine: %s is whitelisted — no block applied.", ip)
            return False
        return self.block_ip(ip, event.attack_type, event.event_id)

    def block_ip(
        self,
        ip: str,
        reason: str,
        event_id: Optional[str],
        *,
        allow_private_block: bool = False,
        duration: Optional[int] = None,
        operator_id: str = "system",
    ) -> bool:
        """
        Block an IP via the OS firewall and persist it in the database.

        Extends expiry if an active block already exists. Refuses whitelisted,
        private/loopback/link-local/multicast, and own-host IPs unless
        `allow_private_block=True` (for RFC1918/own checks).
        """
        if duration is None:
            effective_duration = self._block_duration
        else:
            effective_duration = max(1, min(3600, int(duration)))

        if self._whitelist_manager and self._whitelist_manager.is_whitelisted(ip):
            logger.warning("PreventionEngine: refusing to block whitelisted IP %s.", ip)
            return False

        # Loopback, link-local, multicast, and own host IPs are NEVER blockable
        always_prot, prot_range = _is_always_protected(ip)
        if always_prot:
            logger.warning(
                "PreventionEngine: refusing to block protected special IP %s — range: %s",
                ip,
                prot_range,
            )
            return False
        if _is_own_address(ip):
            logger.warning("PreventionEngine: refusing to block own interface address %s", ip)
            return False

        if not allow_private_block:
            private, range_name = _is_private(ip)
            if private:
                logger.warning(
                    "PreventionEngine: refusing to block private/special IP %s — range: %s",
                    ip,
                    range_name,
                )
                return False

        now = _utc_now()
        expires_at = _utc_future(effective_duration)

        existing = self._block_repo.get_active(ip)
        if existing:
            logger.info("PreventionEngine: extending existing block for %s (was %s).", ip, existing["expires_at"])
            self._block_repo.extend_expiry(ip, expires_at)
            self._log_block(ip, reason, effective_duration)
            return True

        if not self._apply_fw_block(ip):
            logger.error("PreventionEngine: firewall block FAILED for %s.", ip)
            return False

        self._block_repo.insert({
            "event_id": event_id,
            "ip_address": ip,
            "blocked_at": now,
            "expires_at": expires_at,
            "reason": reason,
            "operator_id": operator_id,
        })
        self._log_block(ip, reason, effective_duration)

        if self._socketio_emit:
            try:
                self._socketio_emit("ip_blocked", {
                    "ip": ip,
                    "reason": reason,
                    "blocked_at": now,
                    "expires_at": expires_at,
                })
            except Exception as exc:
                logger.warning("PreventionEngine: SocketIO emit failed: %s", exc)

        logger.info("PreventionEngine: blocked %s for %ds — reason: %s", ip, effective_duration, reason)
        return True

    def unblock_ip(self, ip: str) -> bool:
        """Remove the firewall rule for an IP and mark the block inactive in DB."""
        success = self._apply_fw_unblock(ip)
        self._block_repo.set_inactive(ip)

        if not success:
            logger.error("PreventionEngine: firewall unblock FAILED for %s (DB marked inactive).", ip)
            return False

        if self._log_engine:
            try:
                self._log_engine.log_unblock(ip, reason="manual")
            except Exception:
                pass

        if self._socketio_emit:
            try:
                self._socketio_emit("ip_unblocked", {"ip": ip})
            except Exception:
                pass

        logger.info("PreventionEngine: unblocked %s (manual).", ip)
        return True

    def unblock_all_active(self) -> int:
        """Remove OS firewall rules for all active DB blocks and mark them inactive."""
        count = 0
        for blk in self._block_repo.get_all_active():
            ip = blk.get("ip_address")
            if ip:
                self._apply_fw_unblock(ip)
                self._block_repo.set_inactive(ip)
                count += 1
        return count

    def set_block_duration(self, duration: int) -> None:
        """Update the default block duration from configuration."""
        self._block_duration = max(1, min(3600, int(duration)))

    def _log_block(self, ip: str, reason: str, duration: int) -> None:
        if self._log_engine:
            try:
                self._log_engine.log_block(ip, reason, duration)
            except Exception:
                pass


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _utc_future(seconds: int) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
