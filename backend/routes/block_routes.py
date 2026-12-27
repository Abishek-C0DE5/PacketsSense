"""
block_routes.py — IP blocking endpoints.

POST /block
POST /unblock
GET  /blocked
"""

from __future__ import annotations

from datetime import datetime, timezone

from flask import Blueprint, g, request

from backend.api.dependencies import (
    get_block_repo,
    get_prevention_engine,
    get_stats_service,
    get_whitelist_manager,
)
from backend.middleware.auth_middleware import require_role
from backend.utils.response import error_response, success_response
from backend.utils.validators import validate_ip_address

block_bp = Blueprint("blocks", __name__)


@block_bp.post("/block")
@require_role("admin", "analyst")
def block_ip():
    body = request.get_json(silent=True) or {}
    ip = (body.get("ip") or "").strip()
    reason = (body.get("reason") or "Manual").strip()
    raw_duration = body.get("duration", 120)

    if not ip:
        return error_response("Missing required field: ip", 400, "VALIDATION_ERROR")
    if not validate_ip_address(ip):
        return error_response(f"Invalid IP address: {ip}", 422, "INVALID_IP")
    try:
        duration = int(raw_duration)
    except (TypeError, ValueError):
        return error_response("duration must be an integer.", 422, "VALIDATION_ERROR")
    if duration < 1 or duration > 3600:
        return error_response("duration must be between 1 and 3600 seconds.", 422, "VALIDATION_ERROR")

    wl = get_whitelist_manager()
    if wl is not None and wl.is_whitelisted(ip):
        return error_response(f"{ip} is whitelisted and cannot be blocked.", 409, "WHITELISTED_IP")

    engine = get_prevention_engine()
    if engine is None:
        return error_response("Prevention engine unavailable", 500, "SERVICE_UNAVAILABLE")

    user = getattr(g, "current_user", None) or {}
    operator = user.get("sub", "system")

    success = engine.block_ip(
        ip, reason, None, allow_private_block=True, duration=duration, operator_id=operator
    )
    if not success:
        return error_response(
            f"Failed to block {ip}. Check firewall privileges and ensure the IP is not a protected private/local address.",
            500,
            "BLOCK_FAILED",
        )

    stats = get_stats_service()
    if stats is not None:
        stats.invalidate_cache()

    return success_response(data={"blocked": True, "ip": ip, "duration": duration}, status_code=201)


@block_bp.post("/unblock")
@require_role("admin", "analyst")
def unblock_ip():
    body = request.get_json(silent=True) or {}
    ip = (body.get("ip") or "").strip()

    if not ip:
        return error_response("Missing required field: ip", 400, "VALIDATION_ERROR")
    if not validate_ip_address(ip):
        return error_response(f"Invalid IP address: {ip}", 422, "INVALID_IP")

    block_repo = get_block_repo()
    if block_repo and not block_repo.is_blocked(ip):
        return error_response(f"No active block found for {ip}.", 404, "NOT_FOUND")

    engine = get_prevention_engine()
    if engine is None:
        return error_response("Prevention engine unavailable", 500, "SERVICE_UNAVAILABLE")

    success = engine.unblock_ip(ip)
    if not success:
        return error_response(f"Failed to unblock {ip}.", 500, "BLOCK_FAILED")

    stats = get_stats_service()
    if stats is not None:
        stats.invalidate_cache()

    return success_response(data={"success": True, "ip": ip})


@block_bp.get("/blocked")
def list_blocked():
    block_repo = get_block_repo()
    if block_repo is None:
        return success_response(data={"blocked": []})

    active = block_repo.get_all_active()

    now_dt = datetime.now(timezone.utc)
    for record in active:
        try:
            exp = datetime.strptime(record["expires_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            record["expires_in"] = max(0, int((exp - now_dt).total_seconds()))
        except Exception:
            record["expires_in"] = 0

    return success_response(data={"blocked": active})
