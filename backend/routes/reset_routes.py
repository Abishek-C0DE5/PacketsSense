"""
reset_routes.py — Admin data-clear endpoint.

POST /reset-data — unblocks active OS firewall rules, clears active blocks,
and deletes stored detection events.
"""

from __future__ import annotations

from flask import Blueprint, g

from backend.api import dependencies
from backend.api.dependencies import (
    get_block_repo,
    get_event_repo,
    get_prevention_engine,
    get_stats_service,
)
from backend.middleware.auth_middleware import require_role
from backend.utils.response import error_response, success_response

reset_bp = Blueprint("reset", __name__)


@reset_bp.post("/reset-data")
@require_role("admin")
def reset_data():
    """Remove active OS firewall blocks, deactivate block records, and delete detection events."""
    event_repo = get_event_repo()
    block_repo = get_block_repo()
    prevention = get_prevention_engine()
    stats_svc = get_stats_service()

    if event_repo is None or block_repo is None:
        return error_response("Repositories unavailable", 500, "SERVICE_UNAVAILABLE")

    events_deleted = 0
    blocks_deleted = 0
    errors = []

    # Remove live OS firewall rules before clearing DB state so no orphaned rules remain
    try:
        unblocked = None
        if prevention is not None and hasattr(prevention, "unblock_all_active"):
            unblocked = prevention.unblock_all_active()
        if isinstance(unblocked, int):
            blocks_deleted = unblocked
        else:
            blocks_deleted = block_repo.deactivate_all()
    except Exception as exc:
        errors.append(f"blocks: {exc}")

    try:
        events_deleted = event_repo.delete_all()
    except Exception as exc:
        errors.append(f"events: {exc}")

    if stats_svc:
        try:
            stats_svc.invalidate_cache()
        except Exception:
            pass

    audit = dependencies.get("audit_service")
    if audit:
        user = getattr(g, "current_user", None) or {}
        audit.log(
            user.get("sub", "system"),
            "DATA_RESET",
            "/api/v1/reset-data",
            {"events_deleted": events_deleted, "blocks_cleared": blocks_deleted},
        )

    if errors:
        return error_response(
            f"Partial reset — errors: {'; '.join(errors)}", 500, "PARTIAL_RESET"
        )

    return success_response(
        data={"events_deleted": events_deleted, "blocks_deleted": blocks_deleted},
        message=f"Reset complete: {events_deleted} event(s) and {blocks_deleted} block(s) cleared.",
    )
