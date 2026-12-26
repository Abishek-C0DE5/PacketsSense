"""
lan_scan_service.py — LAN device discovery for PacketSense IDPS.

Discovers unicast hosts on the local network using Scapy ARP scan when raw
sockets are available, falling back to the OS ARP cache (`ip neigh` / `arp -a`).
Excludes multicast, broadcast, loopback, and link-local entries, and performs
reverse-DNS resolution concurrently with a short timeout so scans stay responsive.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import logging
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from typing import Optional

logger = logging.getLogger("netguard.lan_scan")

_CACHE_TTL = 30
_DNS_TIMEOUT = 1.5


class LanScanService:
    """Discovers active unicast LAN hosts via ARP scan or OS ARP cache."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cache: list[dict] = []
        self._cache_time: float = 0.0

    def get_devices(self, interface: Optional[str] = None) -> list[dict]:
        """Return discovered LAN devices, using a 30-second cache when fresh."""
        now = time.monotonic()
        with self._lock:
            if self._cache and now - self._cache_time < _CACHE_TTL:
                return list(self._cache)

        devices = self._scan(interface)

        with self._lock:
            self._cache = devices
            self._cache_time = time.monotonic()

        return devices

    def invalidate(self) -> None:
        """Force the next get_devices() call to run a fresh scan."""
        with self._lock:
            self._cache_time = 0.0

    def _scan(self, interface: Optional[str]) -> list[dict]:
        try:
            return self._scapy_arp_scan(interface)
        except Exception as exc:
            logger.debug("Scapy ARP scan unavailable (%s), falling back to OS ARP cache.", exc)
        try:
            return self._arp_cache_scan()
        except Exception as exc2:
            logger.warning("LanScanService: both scan methods failed: %s", exc2)
            return []

    def _scapy_arp_scan(self, interface: Optional[str]) -> list[dict]:
        from scapy.layers.l2 import ARP, Ether
        from scapy.sendrecv import srp

        target = _get_scan_target(interface)
        if not target:
            return []

        packet = Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=target)
        answered, _ = srp(packet, iface=interface, timeout=2, verbose=False, retry=1)

        now_str = _utc_now()
        raw_devices: list[dict] = []
        seen: set[str] = set()
        for _, received in answered:
            ip = received.psrc
            if not _is_valid_lan_host(ip) or ip in seen:
                continue
            seen.add(ip)
            mac = str(received.hwsrc).upper()
            raw_devices.append({
                "ip": ip,
                "mac": mac,
                "hostname": "",
                "vendor": _mac_vendor(mac),
                "status": "up",
                "last_seen": now_str,
            })

        _populate_hostnames(raw_devices)
        logger.info("LanScanService: found %d devices via ARP scan.", len(raw_devices))
        return _sort_devices(raw_devices)

    def _arp_cache_scan(self) -> list[dict]:
        now_str = _utc_now()
        raw_devices: list[dict] = []
        seen: set[str] = set()

        if sys.platform == "win32":
            output = subprocess.check_output(["arp", "-a"], text=True, timeout=5)
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 2 and _is_valid_lan_host(parts[0]) and "-" in parts[1]:
                    ip = parts[0]
                    mac = parts[1].replace("-", ":").upper()
                    if mac == "FF:FF:FF:FF:FF:FF" or ip in seen:
                        continue
                    seen.add(ip)
                    raw_devices.append({
                        "ip": ip,
                        "mac": mac,
                        "hostname": "",
                        "vendor": _mac_vendor(mac),
                        "status": "up",
                        "last_seen": now_str,
                    })
        else:
            output = subprocess.check_output(["ip", "neigh", "show"], text=True, timeout=5)
            for line in output.splitlines():
                parts = line.split()
                if len(parts) >= 5 and _is_valid_lan_host(parts[0]) and "lladdr" in parts:
                    idx = parts.index("lladdr")
                    ip = parts[0]
                    mac = parts[idx + 1].upper()
                    if mac == "FF:FF:FF:FF:FF:FF" or ip in seen:
                        continue
                    seen.add(ip)
                    state = parts[-1].lower()
                    status = "up" if state in ("reachable", "stale", "delay") else "unknown"
                    raw_devices.append({
                        "ip": ip,
                        "mac": mac,
                        "hostname": "",
                        "vendor": _mac_vendor(mac),
                        "status": status,
                        "last_seen": now_str,
                    })

        _populate_hostnames(raw_devices)
        logger.info("LanScanService: found %d unicast hosts via ARP cache.", len(raw_devices))
        return _sort_devices(raw_devices)


def _is_valid_lan_host(ip: str) -> bool:
    """Return True only for valid unicast IPv4 addresses (excludes multicast/broadcast/loopback/link-local)."""
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_unspecified:
        return False
    if str(addr) == "255.255.255.255" or str(addr).endswith(".255") or str(addr).endswith(".0"):
        return False
    return True


def _populate_hostnames(devices: list[dict]) -> None:
    """Resolve reverse-DNS hostnames concurrently with a bounded total timeout."""
    if not devices:
        return

    def _lookup(ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return ""

    executor = concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(devices)))
    try:
        future_map = {executor.submit(_lookup, d["ip"]): d for d in devices}
        done, _ = concurrent.futures.wait(future_map.keys(), timeout=_DNS_TIMEOUT)
        for fut in done:
            try:
                future_map[fut]["hostname"] = fut.result()
            except Exception:
                pass
    finally:
        executor.shutdown(wait=False)


def _get_scan_target(interface: Optional[str]) -> Optional[str]:
    """Derive the local IPv4 network CIDR (using actual netmask when available)."""
    try:
        import psutil
        addrs = psutil.net_if_addrs()
        iface_list = [interface] if interface else list(addrs.keys())
        for iface in iface_list:
            for snic in addrs.get(iface, []):
                if snic.family == socket.AF_INET and snic.address and not snic.address.startswith("127."):
                    mask = getattr(snic, "netmask", None) or "255.255.255.0"
                    net = ipaddress.IPv4Network(f"{snic.address}/{mask}", strict=False)
                    # Cap scan size at /24 to avoid flooding huge enterprise subnets
                    if net.prefixlen < 24:
                        parts = snic.address.split(".")
                        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
                    return str(net)
    except Exception as exc:
        logger.debug("_get_scan_target failed: %s", exc)
    return None


def _mac_vendor(mac: str) -> str:
    if not mac or len(mac) < 8:
        return ""
    prefix = mac[:8].upper().replace(":", "").replace("-", "")[:6]
    _OUI: dict[str, str] = {
        "FCAA14": "Apple",
        "A4C138": "Apple",
        "3C9AFE": "Apple",
        "DC2B2A": "Apple",
        "001A2B": "Cisco",
        "00507F": "Cisco",
        "001BB1": "Cisco",
        "B827EB": "Raspberry Pi",
        "DCA632": "Raspberry Pi",
        "E45F01": "Raspberry Pi",
        "080027": "VirtualBox",
        "00163E": "Xen",
        "000C29": "VMware",
        "005056": "VMware",
        "001C42": "Parallels",
        "00155D": "Microsoft Hyper-V",
        "606BBD": "Dell",
        "F8DB88": "Dell",
        "74E6E2": "Dell",
        "001E4F": "Dell",
        "3417EB": "HP",
        "3C4A92": "HP",
        "001A4B": "HP",
        "9CEBE8": "Intel",
        "A4C496": "Intel",
        "10027B": "Intel",
        "74D435": "Intel",
    }
    return _OUI.get(prefix, "")


def _sort_devices(devices: list[dict]) -> list[dict]:
    try:
        return sorted(devices, key=lambda d: tuple(int(p) for p in d["ip"].split(".")))
    except Exception:
        return devices


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
