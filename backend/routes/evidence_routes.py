"""evidence_routes.py — Evidence & explanation retrieval endpoint."""

from __future__ import annotations

from flask import Blueprint

from backend.api.dependencies import get_event_repo
from backend.utils.response import error_response, success_response

evidence_bp = Blueprint("evidence", __name__)


@evidence_bp.get("/evidence/<string:event_id>")
def get_evidence(event_id: str):
    repo = get_event_repo()
    if repo is None:
        return error_response("Event repository unavailable", 500, "SERVICE_UNAVAILABLE")

    event_dict = repo.get_by_id(event_id)
    if event_dict is None:
        return error_response(f"Event {event_id} not found.", 404, "NOT_FOUND")

    return success_response(data={
        "event_id": event_id,
        "attack_name": event_dict.get("attack_type"),
        "rule_triggered": event_dict.get("rule_name"),
        "plain_english_text": event_dict.get("explanation", ""),
        "evidence": event_dict.get("evidence", {}),
        "confidence_score": event_dict.get("confidence", 0),
        "severity": event_dict.get("severity", ""),
        "recommendation": event_dict.get("recommendation", ""),
        "source_ip": event_dict.get("source_ip"),
        "destination_ip": event_dict.get("destination_ip"),
        "destination_port": event_dict.get("destination_port"),
        "protocol": event_dict.get("protocol"),
        "blocked": bool(event_dict.get("blocked", False)),
        "mitre_tactic": event_dict.get("mitre_tactic", ""),
        "mitre_technique": event_dict.get("mitre_technique", ""),
        "timestamp": event_dict.get("timestamp"),
    })
