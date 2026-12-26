"""health_routes.py — GET /health and GET /status endpoints."""

from __future__ import annotations

import time

import psutil
from flask import Blueprint

from backend.api import dependencies
from backend.api.dependencies import (
    get_block_repo,
    get_detection_engine,
    get_monitoring_state,
    get_prevention_engine,
    get_stats_service,
)
from backend.utils.response import success_response

health_bp = Blueprint("health", __name__)

_START_TIME: float = time.monotonic()


def _format_uptime(seconds: float) -> str:
    hours, rem = divmod(int(max(0, seconds)), 3600)
    minutes, secs = divmod(rem, 60)
    return f"{hours:02d}:{minutes:02d}:{secs:02d}"


@health_bp.get("/health")
def health():
    """Liveness check."""
    start = dependencies.get("start_time") or _START_TIME
    elapsed = time.monotonic() - start
    return success_response(data={
        "status": "healthy",
        "version": "1.2.0",
        "uptime": _format_uptime(elapsed),
        "uptime_seconds": int(elapsed),
    })


@health_bp.get("/status")
def status():
    """Real-time system & monitoring status overview."""
    state = get_monitoring_state()
    engine = get_detection_engine()
    svc = get_stats_service()
    block_repo = get_block_repo()
    prevention = get_prevention_engine()

    start = dependencies.get("start_time") or _START_TIME
    elapsed = time.monotonic() - start

    monitoring = state.active if state else False
    interface = state.interface if state else ""
    packets = state.packets_processed if state else 0
    if block_repo is not None:
        raw_cnt = block_repo.count_active() if hasattr(block_repo, "count_active") else None
        active_blocks = raw_cnt if isinstance(raw_cnt, int) else len(block_repo.get_all_active())
    else:
        active_blocks = state.active_blocks if state else 0

    health_score = svc.get_health_score() if svc else -1

    try:
        cpu_percent = round(psutil.cpu_percent(interval=None), 1)
        memory_percent = round(psutil.virtual_memory().percent, 1)
    except Exception:
        cpu_percent = None
        memory_percent = None

    return success_response(data={
        "monitoring": monitoring,
        "interface": interface,
        "packets_processed": packets,
        "active_blocks": active_blocks,
        "detection_engine_running": engine.is_running if engine else False,
        "firewall_available": bool(prevention.firewall_available) if prevention else False,
        "health_score": health_score,
        "cpu_percent": cpu_percent,
        "memory_percent": memory_percent,
        "uptime": _format_uptime(elapsed),
        "uptime_seconds": int(elapsed),
    })
