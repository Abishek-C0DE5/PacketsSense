"""
timeline_routes.py — Incident lifecycle timeline for a single threat event.

GET /timeline/<event_id>
"""

from __future__ import annotations

from flask import Blueprint

from backend.api.dependencies import get, get_event_repo, get_whitelist_manager
from backend.utils.response import error_response, success_response

timeline_bp = Blueprint("timeline", __name__)


def _build_timeline(event: dict, block: dict | None, is_whitelisted: bool = False) -> list[dict]:
    """Build factual lifecycle entries for a threat event from stored DB state."""
    detected_ts = event["timestamp"]
    mitre = " ".join(filter(None, [event.get("mitre_tactic"), event.get("mitre_technique")]))
    mitre_suffix = f" ({mitre})" if mitre else ""

    steps = [
        {
            "step_name": "Detected",
            "timestamp": detected_ts,
            "description": (
                f"{event.get('attack_type', 'Threat')} detected by {event.get('rule_name', 'rule')}"
                f" from {event.get('source_ip', 'unknown')}{mitre_suffix}"
            ),
            "status": "completed",
        },
        {
            "step_name": "Explained",
            "timestamp": detected_ts,
            "description": event.get("explanation") or "Plain-English explanation generated.",
            "status": "completed",
        },
    ]

    if block:
        if block.get("active"):
            block_desc = (
                f"Source IP {block['ip_address']} blocked via firewall "
                f"(expires {block.get('expires_at', 'unknown')})."
            )
        else:
            block_desc = (
                f"Source IP {block['ip_address']} was blocked at {block.get('blocked_at')} "
                f"and unblocked at {block.get('unblock_time') or block.get('expires_at')}."
            )
        steps.append({
            "step_name": "Blocked",
            "timestamp": block.get("blocked_at"),
            "description": block_desc,
            "status": "completed",
        })
    elif is_whitelisted:
        steps.append({
            "step_name": "Blocked",
            "timestamp": None,
            "description": f"Source IP {event.get('source_ip')} is whitelisted — monitored only.",
            "status": "skipped",
        })
    else:
        steps.append({
            "step_name": "Blocked",
            "timestamp": None,
            "description": "No firewall block applied (monitoring mode or protected address).",
            "status": "skipped",
        })

    steps.append({
        "step_name": "Logged",
        "timestamp": detected_ts,
        "description": "Recorded in SQLite events store and detections.log.",
        "status": "completed",
    })

    return steps


@timeline_bp.get("/timeline/<string:event_id>")
def get_timeline(event_id: str):
    event_repo = get_event_repo()
    if event_repo is None:
        return error_response("Event repository unavailable.", 500, "SERVICE_UNAVAILABLE")

    event = event_repo.get_by_id(event_id)
    if event is None:
        return error_response(f"Event {event_id} not found.", 404, "NOT_FOUND")

    block_repo = get("block_repo")
    block = None
    if block_repo is not None:
        raw_block = (
            block_repo.get_for_event(event_id, event["source_ip"])
            if hasattr(block_repo, "get_for_event")
            else block_repo.get_active(event["source_ip"])
        )
        if isinstance(raw_block, dict):
            block = raw_block

    wl = get_whitelist_manager()
    is_wl = bool(wl.is_whitelisted(event["source_ip"])) if wl else False

    entries = _build_timeline(event, block, is_whitelisted=is_wl)
    return success_response(data={"event": event, "timeline": entries})
