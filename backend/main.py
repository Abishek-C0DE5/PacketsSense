"""PacketSense IDPS application entry point."""

from __future__ import annotations

# Eventlet monkey-patches select/socket, which breaks Scapy's pcap fd handling
# on Windows and Python 3.14+. Use threading mode there; eventlet on Linux <3.14.
import os as _os
import sys as _sys

if _sys.platform == "win32":
    _os.environ["SOCKETIO_ASYNC_MODE"] = "threading"
elif _sys.version_info < (3, 14):
    import eventlet
    eventlet.monkey_patch()
else:
    _os.environ.setdefault("SOCKETIO_ASYNC_MODE", "threading")

import logging
import queue
import sys
import time
from contextlib import contextmanager
from pathlib import Path

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from backend.env_config import load_env
from backend.paths import get_data_root
from backend.services.config_service import ConfigurationManager
from backend.services.log_service import LoggingEngine, setup_logging

_DATA_ROOT = get_data_root()
env = load_env(_DATA_ROOT)
config_manager = ConfigurationManager()
settings = config_manager.load()

log_level = env.log_level
setup_logging()
logger = logging.getLogger("netguard.main")
logger.setLevel(log_level)
logger.info("PacketSense IDPS starting up...")

_START_TIME = time.monotonic()

# Database
from sqlalchemy.orm import sessionmaker
from database.init_db import get_engine, initialize_db

db_url = env.database_url
if db_url.startswith("sqlite:///") and not db_url.startswith("sqlite:////"):
    db_path = _DATA_ROOT / "database" / "netguard.db"
    db_url = f"sqlite:///{db_path}"

initialize_db(db_url)
engine = get_engine(db_url)


@contextmanager
def session_factory():
    """Provide a transactional SQLAlchemy session."""
    SessionLocal = sessionmaker(bind=engine)
    session = SessionLocal()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


logger.info("Database initialised at: %s", db_url)

# Repositories
from backend.repositories.block_repository import BlockRepository
from backend.repositories.event_repository import EventRepository
from backend.repositories.log_repository import LogRepository
from backend.repositories.settings_repository import SettingsRepository
from backend.repositories.whitelist_repository import WhitelistRepository

event_repo = EventRepository(session_factory)
block_repo = BlockRepository(session_factory)
whitelist_repo = WhitelistRepository(session_factory)
log_repo = LogRepository(session_factory)
settings_repo = SettingsRepository(session_factory)

# Core Services
from backend.services.audit_service import AuditService
from backend.services.auth_service import AuthService
from backend.services.detection_service import DetectionEngine
from backend.services.expiry_service import ExpiryThread
from backend.services.explain_service import ExplainabilityEngine
from backend.services.lan_scan_service import LanScanService
from backend.services.monitor_service import MonitoringState, MonitorService
from backend.services.prevention_service import PreventionEngine
from backend.services.stats_service import StatsService
from backend.services.whitelist_service import WhitelistManager
from detection.capture.sniffer import CaptureEngine

monitoring_state = MonitoringState()
packet_queue: queue.Queue = queue.Queue(maxsize=10000)
event_queue: queue.Queue = queue.Queue(maxsize=1000)

log_engine = LoggingEngine(event_queue=event_queue, event_repo=event_repo, log_repo=log_repo)

whitelist_manager = WhitelistManager(whitelist_repo)
whitelist_manager.sync_from_db()

stats_service = StatsService(
    event_repo,
    block_repo,
    monitoring_state,
    whitelist_manager=whitelist_manager,
    config_manager=config_manager,
)
explain_engine = ExplainabilityEngine(whitelist_manager)


def _emit_socketio(event_name: str, data: dict) -> None:
    """Safely emit a SocketIO event."""
    try:
        from backend.api import socketio
        socketio.emit(event_name, data)
    except Exception as exc:
        logger.debug("SocketIO emit failed: %s", exc)


prevention_engine = PreventionEngine(
    block_repo=block_repo,
    whitelist_manager=whitelist_manager,
    log_engine=log_engine,
    block_duration=settings.block_duration,
    socketio_emit=_emit_socketio,
)

try:
    prevention_engine.verify_privileges()
    prevention_engine.restore_on_startup()
except RuntimeError as exc:
    logger.warning("Firewall privilege check failed: %s", exc)
    logger.warning("Continuing in detection-only mode (firewall blocking unavailable).")


def _on_threat_event(threat_event) -> None:
    """Callback invoked by DetectionEngine for every confirmed ThreatEvent."""
    try:
        # Attempt prevention first so explanation, DB row, and live push reflect real block status.
        blocked = prevention_engine.handle_event(threat_event)
        threat_event.blocked = bool(blocked)

        explanation = explain_engine.explain(threat_event)

        # Hand off to LoggingEngine for async DB persistence.
        log_engine.log_event(threat_event, explanation)
        stats_service.invalidate_cache()

        _emit_socketio("new_threat", {
            "event_id": threat_event.event_id,
            "attack_type": threat_event.attack_type,
            "source_ip": threat_event.source_ip,
            "severity": threat_event.severity,
            "confidence": threat_event.confidence,
            "timestamp": threat_event.timestamp,
            "blocked": threat_event.blocked,
            "mitre_tactic": getattr(threat_event, "mitre_tactic", ""),
            "mitre_technique": getattr(threat_event, "mitre_technique", ""),
            "explanation": explanation.plain_english_text,
            "recommendation": explanation.recommendation,
            "rule_name": threat_event.rule_name,
            "evidence": threat_event.evidence,
        })
    except Exception as exc:
        logger.error("on_threat_event error: %s", exc, exc_info=True)


detection_engine = DetectionEngine(
    packet_queue=packet_queue,
    on_event=_on_threat_event,
    config_manager=config_manager,
)

capture_engine = CaptureEngine(
    packet_queue,
    socketio_emit=_emit_socketio,
    stats_service=stats_service,
    monitoring_state=monitoring_state,
)

monitor_service = MonitorService(
    capture_engine=capture_engine,
    detection_engine=detection_engine,
    state=monitoring_state,
    log_engine=log_engine,
    socketio_emit=_emit_socketio,
)

expiry_thread = ExpiryThread(
    block_repo=block_repo,
    log_engine=log_engine,
    socketio_emit=_emit_socketio,
)

audit_service = AuditService(session_factory)
auth_service = AuthService(settings_repo, audit_service)
lan_scan_service = LanScanService()

# Register all services in the dependency container
from backend.api import dependencies

dependencies.register("config", config_manager)
dependencies.register("session_factory", session_factory)
dependencies.register("db_url", db_url)
dependencies.register("start_time", _START_TIME)
dependencies.register("monitoring_state", monitoring_state)
dependencies.register("monitor_service", monitor_service)
dependencies.register("detection_engine", detection_engine)
dependencies.register("explain_engine", explain_engine)
dependencies.register("prevention_engine", prevention_engine)
dependencies.register("whitelist_manager", whitelist_manager)
dependencies.register("log_engine", log_engine)
dependencies.register("stats_service", stats_service)
dependencies.register("event_repo", event_repo)
dependencies.register("block_repo", block_repo)
dependencies.register("log_repo", log_repo)
dependencies.register("settings_repo", settings_repo)
dependencies.register("whitelist_repo", whitelist_repo)
dependencies.register("audit_service", audit_service)
dependencies.register("auth_service", auth_service)
dependencies.register("lan_scan_service", lan_scan_service)

# Flask app
from flask import request as _flask_request
from backend.api import create_app, socketio as _socketio

app = create_app()
app.config["JWT_AUTH_ENABLED"] = True


@_socketio.on("connect")
def on_client_connect(auth=None):
    """Require valid JWT on Socket.IO handshake when JWT auth is enabled."""
    if app.config.get("JWT_AUTH_ENABLED"):
        token = None
        if isinstance(auth, dict):
            token = auth.get("token")
        if not token:
            header = _flask_request.headers.get("Authorization", "")
            if header.startswith("Bearer "):
                token = header[7:].strip()
        if not token:
            logger.debug("Rejected unauthenticated Socket.IO connection.")
            return False
        try:
            auth_service.verify_token(token)
        except Exception:
            logger.debug("Rejected Socket.IO connection with invalid token.")
            return False
    logger.debug("Dashboard client connected.")
    return True


@_socketio.on("disconnect")
def on_client_disconnect():
    logger.debug("Dashboard client disconnected.")


@_socketio.on("request_live_stats")
def on_request_live_stats():
    data = stats_service.get_live_stats()
    data["health_score"] = stats_service.get_health_score()
    _socketio.emit("live_stats", data)


def _background_live_stats():
    """Emit live_stats to all connected clients every refresh interval."""
    while True:
        refresh = config_manager.get("dashboard_refresh_interval") or 1
        _socketio.sleep(refresh)
        try:
            data = stats_service.get_live_stats()
            data["health_score"] = stats_service.get_health_score()
            _socketio.emit("live_stats", data)
        except Exception as exc:
            logger.debug("live_stats emit error: %s", exc)


if __name__ == "__main__":
    logger.info("Starting background services...")
    log_engine.start(scheduler=_socketio.start_background_task)
    expiry_thread.start()
    detection_engine.start()

    _socketio.start_background_task(_background_live_stats)

    log_engine.log_system(
        "INFO", "main", "STARTUP",
        "PacketSense IDPS started successfully.",
        metadata={"db_url": db_url, "log_level": log_level},
    )

    host = env.flask_host
    port = env.flask_port
    debug = settings.debug

    tls_cert = env.tls_cert_file
    tls_key = env.tls_key_file
    ssl_context = None
    if tls_cert and tls_key:
        import ssl as _ssl
        _ctx = _ssl.SSLContext(_ssl.PROTOCOL_TLS_SERVER)
        _ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
        _ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
        ssl_context = _ctx
        logger.info("TLS enabled — cert=%s (TLS 1.2+ minimum)", tls_cert)
        logger.info("Dashboard available at https://localhost:%d", port)
        logger.info("API base URL: https://localhost:%d/api/v1", port)
    else:
        logger.info("Dashboard available at http://localhost:%d", port)
        logger.info("API base URL: http://localhost:%d/api/v1", port)

    run_kwargs = dict(host=host, port=port, debug=debug, use_reloader=False)
    if _os.environ.get("SOCKETIO_ASYNC_MODE") == "threading":
        run_kwargs["allow_unsafe_werkzeug"] = True
    if ssl_context is not None:
        run_kwargs["ssl_context"] = ssl_context
    _socketio.run(app, **run_kwargs)
