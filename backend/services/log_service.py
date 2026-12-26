"""
Logging engine for PacketSense IDPS.

Three rotating log outputs:
  - logs/system.log      — INFO lifecycle events
  - logs/detections.log  — every ThreatEvent, block, and unblock
  - logs/errors.log      — WARNING and above from all modules

A background Logging_Thread consumes (ThreatEvent, Explanation) tuples from
event_queue and persists them to SQLite in batches without blocking capture.
"""

from __future__ import annotations

import logging
import queue
import re
import threading
import time
from datetime import datetime, timezone
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from detection.rules.base_rule import Explanation, ThreatEvent

from backend.paths import get_data_root

_PROJECT_ROOT: Path = get_data_root()
_LOGS_DIR: Path = _PROJECT_ROOT / "logs"

_SYSTEM_LOG: Path = _LOGS_DIR / "system.log"
_DETECTIONS_LOG: Path = _LOGS_DIR / "detections.log"
_ERRORS_LOG: Path = _LOGS_DIR / "errors.log"

_MAX_BYTES: int = 10 * 1024 * 1024
_BACKUP_COUNT: int = 5

_SENSITIVE_KEYS: frozenset = frozenset({
    "password", "passwd", "secret", "token",
    "private_key", "api_key", "auth", "credential",
})

_SENSITIVE_PATTERN = re.compile(
    r"\b(?:" + "|".join(re.escape(k) for k in _SENSITIVE_KEYS) + r")\b(?:[=:\s]+\S+)?",
    re.IGNORECASE,
)

_STOP_SENTINEL = object()


def get_system_logger() -> logging.Logger:
    return logging.getLogger("netguard.system")


def get_detection_logger() -> logging.Logger:
    return logging.getLogger("netguard.detections")


def get_error_logger() -> logging.Logger:
    return logging.getLogger("netguard.errors")


def setup_logging() -> None:
    """Configure all three rotating file handlers. Safe to call multiple times."""
    _LOGS_DIR.mkdir(parents=True, exist_ok=True)
    _configure_logger("netguard.system", _SYSTEM_LOG, level=logging.INFO)
    _configure_logger("netguard.detections", _DETECTIONS_LOG, level=logging.INFO)
    _configure_logger("netguard.errors", _ERRORS_LOG, level=logging.WARNING)
    root = logging.getLogger("netguard")
    root.setLevel(logging.DEBUG)
    root.propagate = False


def _configure_logger(name: str, path: Path, level: int) -> None:
    logger = logging.getLogger(name)
    logger.setLevel(level)
    logger.propagate = False
    for handler in logger.handlers:
        if isinstance(handler, RotatingFileHandler) and handler.baseFilename == str(path):
            return
    handler = RotatingFileHandler(path, maxBytes=_MAX_BYTES, backupCount=_BACKUP_COUNT, encoding="utf-8")
    handler.setLevel(level)
    handler.setFormatter(logging.Formatter(
        "%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    ))
    logger.addHandler(handler)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _redact_sensitive(message: str) -> str:
    return _SENSITIVE_PATTERN.sub("[REDACTED]", message)


class LoggingEngine:
    """Async logging engine with a background batch-persisting consumer."""

    _BATCH_SIZE = 50
    _BATCH_FLUSH_SECONDS = 0.2

    def __init__(
        self,
        event_queue: Optional[queue.Queue] = None,
        event_repo=None,
        log_repo=None,
    ) -> None:
        self._event_queue: queue.Queue = event_queue if event_queue is not None else queue.Queue()
        self._event_repo = event_repo
        self._log_repo = log_repo
        self._thread: Optional[threading.Thread] = None
        self._running: bool = False
        self._stop_event = threading.Event()
        self._sys_log = get_system_logger()
        self._det_log = get_detection_logger()
        self._err_log = get_error_logger()

    def start(self, scheduler=None) -> None:
        """Start the background Logging_Thread (or scheduler task). Idempotent."""
        if self._thread and self._thread.is_alive():
            return
        if self._running:
            return
        self._stop_event.clear()
        self._running = True
        if scheduler is not None:
            scheduler(self._logging_loop)
            self._thread = None
        else:
            self._thread = threading.Thread(target=self._logging_loop, name="Logging_Thread", daemon=True)
            self._thread.start()
        self._sys_log.info("LoggingEngine started.")
        self._persist_system_log("INFO", "LoggingEngine", "STARTUP", "LoggingEngine started.")

    def stop(self) -> None:
        """Signal the Logging_Thread to drain and stop (waits up to 5 s)."""
        was_running = self._running
        self._running = False
        if self._thread and self._thread.is_alive():
            self._event_queue.put(_STOP_SENTINEL)
            self._thread.join(timeout=5.0)
            self._thread = None
        elif was_running:
            self._event_queue.put(_STOP_SENTINEL)
        self._stop_event.set()
        self._sys_log.info("LoggingEngine stopped.")
        self._persist_system_log("INFO", "LoggingEngine", "SHUTDOWN", "LoggingEngine stopped.")

    def log_event(self, event: "ThreatEvent", explanation: "Explanation") -> None:
        """Write detection to detections.log synchronously and enqueue for DB persistence."""
        action = "BLOCKED" if event.blocked else "DETECTED"
        self._det_log.info(
            "DETECTION | timestamp=%s source_ip=%s attack_type=%s "
            "severity=%s confidence=%s rule=%s action=%s",
            event.timestamp,
            event.source_ip,
            event.attack_type,
            event.severity,
            event.confidence,
            event.rule_name,
            action,
        )
        try:
            self._event_queue.put_nowait((event, explanation))
        except queue.Full:
            self._err_log.error(
                "LoggingEngine: event_queue full — dropping event %s",
                getattr(event, "event_id", "?"),
            )
            try:
                from backend.services.drop_metrics import DropMetrics
                DropMetrics.get().increment("event_log")
            except Exception:
                pass

    def log_block(self, ip: str, reason: str, duration: int) -> None:
        self._det_log.info("BLOCK     | ip=%s reason=%s duration=%ds", ip, reason, duration)
        self._persist_system_log(
            level="INFO",
            module="PreventionEngine",
            event="IP_BLOCKED",
            message=f"Blocked {ip} for {duration}s — reason: {reason}",
            metadata={"ip": ip, "reason": reason, "duration": duration},
        )

    def log_unblock(self, ip: str, reason: str = "expired") -> None:
        self._det_log.info("UNBLOCK   | ip=%s reason=%s", ip, reason)
        self._persist_system_log(
            level="INFO",
            module="PreventionEngine",
            event="IP_UNBLOCKED",
            message=f"Unblocked {ip} — reason: {reason}",
            metadata={"ip": ip, "reason": reason},
        )

    def log_system(
        self,
        level: str,
        module: str,
        event: str,
        message: str,
        metadata: Optional[dict] = None,
    ) -> None:
        numeric = getattr(logging, level.upper(), logging.INFO)
        safe_message = _redact_sensitive(message)
        self._sys_log.log(numeric, "%s | %s — %s", module, event, safe_message)
        if level.upper() in ("WARNING", "ERROR", "CRITICAL"):
            self._err_log.log(numeric, "%s | %s — %s", module, event, safe_message)
        self._persist_system_log(level, module, event, safe_message, metadata)

    def _logging_loop(self) -> None:
        batch: list[dict] = []
        sys_batch: list[dict] = []
        while not self._stop_event.is_set():
            try:
                try:
                    item = self._event_queue.get(timeout=self._BATCH_FLUSH_SECONDS)
                except queue.Empty:
                    self._flush_batch(batch, sys_batch)
                    continue
                if item is _STOP_SENTINEL:
                    self._drain_queue(batch, sys_batch)
                    self._flush_batch(batch, sys_batch)
                    break
                self._collect_queue_item(item, batch, sys_batch)
                if len(batch) >= self._BATCH_SIZE:
                    self._flush_batch(batch, sys_batch)
                time.sleep(0)
            except Exception as exc:  # noqa: BLE001
                self._err_log.error(
                    "LoggingEngine: logging loop error (continuing) — %s",
                    exc,
                    exc_info=True,
                )
                time.sleep(1.0)

    def _drain_queue(self, batch: list, sys_batch: list) -> None:
        while True:
            try:
                item = self._event_queue.get_nowait()
                if item is not _STOP_SENTINEL:
                    self._collect_queue_item(item, batch, sys_batch)
            except queue.Empty:
                break

    def _collect_queue_item(self, item: Any, batch: list, sys_batch: list) -> None:
        try:
            if isinstance(item, tuple) and len(item) == 2:
                event, explanation = item
                event_data = self._build_event_data(event, explanation)
                if event_data is not None:
                    batch.append(event_data)
                self._buffer_detection_system_log(event, sys_batch)
            else:
                self._err_log.warning("LoggingEngine: unexpected queue item type %s", type(item).__name__)
        except Exception as exc:  # noqa: BLE001
            self._err_log.error(
                "LoggingEngine._collect_queue_item unhandled exception: %s",
                exc,
                exc_info=True,
            )

    def _flush_batch(self, batch: list, sys_batch: list) -> None:
        if batch and self._event_repo is not None:
            to_insert = list(batch)
            try:
                self._event_repo.insert_many(to_insert)
            except Exception as exc:  # noqa: BLE001
                self._err_log.error("LoggingEngine: batch insert failed — %s", exc, exc_info=True)
        if sys_batch and self._log_repo is not None:
            to_insert_logs = list(sys_batch)
            try:
                self._log_repo.insert_many(to_insert_logs)
            except Exception as exc:  # noqa: BLE001
                self._err_log.error("LoggingEngine: system-log batch insert failed — %s", exc, exc_info=True)
        batch.clear()
        sys_batch.clear()

    def _build_event_data(self, event: "ThreatEvent", explanation: "Explanation") -> Optional[dict]:
        try:
            return {
                "event_id": event.event_id,
                "timestamp": event.timestamp,
                "attack_type": event.attack_type,
                "source_ip": event.source_ip,
                "destination_ip": event.destination_ip or "",
                "source_port": event.source_port,
                "destination_port": event.destination_port,
                "protocol": event.protocol,
                "rule_name": event.rule_name,
                "severity": event.severity,
                "confidence": event.confidence,
                "packet_count": event.packet_count,
                "evidence": event.evidence,
                "explanation": explanation.plain_english_text,
                "recommendation": explanation.recommendation,
                "blocked": event.blocked,
                "mitre_tactic": getattr(event, "mitre_tactic", ""),
                "mitre_technique": getattr(event, "mitre_technique", ""),
            }
        except Exception as exc:  # noqa: BLE001
            self._err_log.error(
                "LoggingEngine: failed to build event data for %s — %s",
                getattr(event, "event_id", "?"),
                exc,
                exc_info=True,
            )
            return None

    def _buffer_detection_system_log(self, event: "ThreatEvent", sys_batch: list) -> None:
        try:
            sys_batch.append({
                "timestamp": _utc_now(),
                "level": "INFO",
                "module": "DetectionEngine",
                "event": event.attack_type.upper().replace(" ", "_"),
                "message": (
                    f"Detected {event.attack_type} from {event.source_ip} — "
                    f"severity={event.severity} confidence={event.confidence}"
                ),
                "metadata": {
                    "event_id": event.event_id,
                    "source_ip": event.source_ip,
                    "rule_name": event.rule_name,
                    "blocked": event.blocked,
                },
            })
        except Exception as exc:  # noqa: BLE001
            self._err_log.error(
                "LoggingEngine: failed to buffer system log for %s — %s",
                getattr(event, "event_id", "?"),
                exc,
                exc_info=True,
            )

    def _persist_system_log(
        self,
        level: str,
        module: str,
        event: str,
        message: str,
        metadata: Optional[dict] = None,
    ) -> None:
        if self._log_repo is None:
            return
        try:
            safe_meta = {
                k: v for k, v in (metadata or {}).items()
                if k.lower() not in _SENSITIVE_KEYS
            } or None
            self._log_repo.insert(
                timestamp=_utc_now(),
                level=level.upper(),
                module=module,
                event=event,
                message=_redact_sensitive(message),
                metadata=safe_meta,
            )
        except Exception as exc:  # noqa: BLE001
            self._err_log.error(
                "LoggingEngine._persist_system_log DB insert failed: %s",
                exc,
                exc_info=True,
            )
