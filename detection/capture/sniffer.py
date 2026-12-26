"""
Packet capture engine for PacketSense IDPS.

Opens a real network interface via Scapy and forwards decoded packets to the
detection pipeline through a thread-safe queue. Never fabricates or simulates
traffic; if live capture cannot start, reports the failure cleanly and stops.
"""

from __future__ import annotations

import logging
import queue
import sys
import threading
from typing import Optional

from detection.parsers.packet_decoder import PacketDecoder

logger = logging.getLogger("netguard.capture_engine")
_system_logger = logging.getLogger("netguard.system")

_SCAPY_AVAILABLE = False
try:
    from scapy.sendrecv import sniff as _scapy_sniff  # noqa: F401
    if sys.platform == "win32":
        from scapy.arch.windows import get_windows_if_list as _gwil  # noqa: F401
    _SCAPY_AVAILABLE = True
except Exception:
    pass


class CaptureEngine:
    """Scapy-based live packet capture engine."""

    def __init__(
        self,
        packet_queue: queue.Queue,
        socketio_emit=None,
        stats_service=None,
        monitoring_state=None,
    ) -> None:
        self._packet_queue = packet_queue
        self._decoder = PacketDecoder()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._interface: str = ""
        self._socketio_emit = socketio_emit
        self._stats_service = stats_service
        self._monitoring_state = monitoring_state
        self._last_error: Optional[str] = None

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @property
    def last_error(self) -> Optional[str]:
        return self._last_error

    def start(self, interface: str) -> None:
        """Verify live capture capability and start capturing on `interface`."""
        if self.is_running:
            raise RuntimeError("CaptureEngine is already running.")

        if not _SCAPY_AVAILABLE:
            msg = "Scapy is not available. Install scapy and libpcap/Npcap for live packet capture."
            self._last_error = msg
            raise RuntimeError(msg)

        # Quick preflight check so callers get an honest synchronous error when
        # Npcap/libpcap or raw-socket privileges are unavailable.
        self._preflight_check(interface)

        self._interface = interface
        self._last_error = None
        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._capture_loop,
            name="Packet_Capture_Thread",
            daemon=True,
        )
        self._thread.start()
        logger.info("CaptureEngine started on interface '%s'.", interface)

    def stop(self) -> None:
        """Stop packet capture and join the capture thread."""
        if not self.is_running:
            return
        logger.info("CaptureEngine stopping on interface '%s'.", self._interface)
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=3.0)
            self._thread = None
        logger.info("CaptureEngine stopped.")

    def _preflight_check(self, interface: str) -> None:
        """Probe whether Scapy can open `interface` for live sniffing."""
        from scapy.sendrecv import sniff

        probe_ok = [False]
        probe_exc: list[Optional[Exception]] = [None]

        def _probe() -> None:
            try:
                sniff(
                    iface=interface,
                    store=False,
                    timeout=0.2,
                    count=1,
                    stop_filter=lambda _: True,
                )
                probe_ok[0] = True
            except Exception as exc:  # noqa: BLE001
                probe_exc[0] = exc

        probe_thread = threading.Thread(target=_probe, name="Capture_Probe", daemon=True)
        probe_thread.start()
        probe_thread.join(timeout=3.0)

        if not probe_ok[0]:
            detail = str(probe_exc[0]) if probe_exc[0] else "capture probe timed out"
            hint = (
                "Install Npcap (https://npcap.com/) and run as Administrator."
                if sys.platform == "win32"
                else "Ensure libpcap is installed and run with root or CAP_NET_RAW."
            )
            msg = f"Live packet capture unavailable on '{interface}': {detail}. {hint}"
            self._last_error = msg
            raise RuntimeError(msg)

    def _on_packet(self, raw_pkt) -> None:
        """Scapy callback invoked for every captured packet."""
        try:
            decoded = self._decoder.decode(raw_pkt)
            if decoded is None:
                _system_logger.debug("CaptureEngine: discarded non-IP/undecodable packet.")
                return
            self._packet_queue.put_nowait(decoded)
            if self._monitoring_state is not None:
                try:
                    self._monitoring_state.increment_packets()
                except Exception:
                    pass
            if self._stats_service is not None:
                try:
                    self._stats_service.record_packet()
                except Exception:
                    pass
        except queue.Full:
            _system_logger.warning("CaptureEngine: packet_queue is full — dropping packet.")
            try:
                from backend.services.drop_metrics import DropMetrics
                DropMetrics.get().increment("capture_packet")
            except Exception:
                pass
        except Exception as exc:  # noqa: BLE001
            _system_logger.warning(
                "CaptureEngine: error processing packet — %s: %s",
                type(exc).__name__,
                exc,
            )

    def _capture_loop(self) -> None:
        """Continuously capture packets from the configured network interface."""
        try:
            from scapy.sendrecv import sniff

            logger.info("CaptureEngine: live capture active on '%s'.", self._interface)
            while not self._stop_event.is_set():
                sniff(
                    iface=self._interface,
                    prn=self._on_packet,
                    store=False,
                    timeout=0.5,
                    count=0,
                )
        except Exception as exc:  # noqa: BLE001
            msg = f"Capture failed on '{self._interface}': {exc}"
            self._last_error = msg
            _system_logger.error("CaptureEngine: %s", msg, exc_info=True)
            if self._monitoring_state is not None:
                try:
                    self._monitoring_state.set_inactive()
                except Exception:
                    pass
            if self._socketio_emit:
                try:
                    self._socketio_emit("monitoring_error", {
                        "interface": self._interface,
                        "error": msg,
                    })
                    self._socketio_emit("monitoring_status", {
                        "active": False,
                        "interface": "",
                    })
                except Exception:
                    pass
