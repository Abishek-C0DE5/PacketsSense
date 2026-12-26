"""
detection_routes.py — Detection event endpoints.

GET  /detections           (filterable, searchable, paginated)
GET  /detections/<id>      (single event detail)
POST /detect               (ingest an external detection event through the pipeline)
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from flask import Blueprint, request

from backend.api.dependencies import (
    get_detection_engine,
    get_event_repo,
    get_explain_engine,
    get_prevention_engine,
    get_stats_service,
)
from backend.middleware.auth_middleware import require_role
from backend.utils.response import error_response, success_response
from backend.utils.validators import validate_ip_address, validate_severity
from detection.rules.base_rule import ThreatEvent

detection_bp = Blueprint("detections", __name__)


@detection_bp.get("/detections")
def list_detections():
    raw_limit = request.args.get("limit", "50")
    raw_offset = request.args.get("offset", "0")
    try:
        limit = int(raw_limit)
        offset = int(raw_offset)
    except (ValueError, TypeError):
        return error_response(
            "limit and offset must be integers.", 422, "INVALID_PAGINATION_PARAMS"
        )
    if limit < 1 or offset < 0:
        return error_response(
            "limit must be >= 1 and offset must be >= 0.", 422, "INVALID_PAGINATION_PARAMS"
        )
    limit = min(limit, 500)

    filters = {}
    severity = request.args.get("severity")
    attack_type = request.args.get("attack_type")
    source_ip = request.args.get("source_ip")
    date = request.args.get("date")
    search = request.args.get("search", "").strip()

    if severity:
        if not validate_severity(severity):
            return error_response(
                f"Invalid severity: {severity}. Must be one of Low, Medium, High, Critical.",
                422,
                "VALIDATION_ERROR",
            )
        filters["severity"] = severity

    if attack_type:
        filters["attack_type"] = attack_type

    if source_ip:
        if not validate_ip_address(source_ip):
            return error_response(f"Invalid IP address: {source_ip}", 422, "INVALID_IP")
        filters["source_ip"] = source_ip

    if date:
        filters["date"] = date

    if search:
        filters["search"] = search

    repo = get_event_repo()
    if repo is None:
        return error_response("Event repository unavailable", 500, "SERVICE_UNAVAILABLE")

    events = repo.get_all(filters=filters, limit=limit, offset=offset)
    total = repo.count_filtered(filters=filters)
    return success_response(data={
        "events": events,
        "count": len(events),
        "total": total,
        "limit": limit,
        "offset": offset,
    })


@detection_bp.get("/detections/<string:event_id>")
def get_detection(event_id: str):
    repo = get_event_repo()
    if repo is None:
        return error_response("Event repository unavailable", 500, "SERVICE_UNAVAILABLE")

    event = repo.get_by_id(event_id)
    if event is None:
        return error_response(f"Event {event_id} not found.", 404, "NOT_FOUND")

    return success_response(data=event)


@detection_bp.post("/detect")
@require_role("admin", "analyst")
def detect():
    """Ingest a detection event, explain it, persist it, and broadcast via Socket.IO."""
    body = request.get_json(silent=True)
    if not body:
        return error_response("Request body required.", 400, "VALIDATION_ERROR")

    required = ["attack_type", "source_ip", "severity", "rule"]
    missing = [f for f in required if not body.get(f)]
    if missing:
        return error_response(
            f"Missing required fields: {', '.join(missing)}", 400, "VALIDATION_ERROR"
        )

    if not validate_ip_address(body["source_ip"]):
        return error_response(f"Invalid source IP: {body['source_ip']}", 422, "INVALID_IP")

    if not validate_severity(body["severity"]):
        return error_response(
            f"Invalid severity: {body['severity']}. Must be one of Low, Medium, High, Critical.",
            422,
            "VALIDATION_ERROR",
        )

    event_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    confidence = max(0, min(100, int(body.get("confidence", 85))))
    evidence = body.get("evidence") if isinstance(body.get("evidence"), dict) else {}

    threat = ThreatEvent(
        event_id=event_id,
        timestamp=now,
        attack_type=str(body["attack_type"]),
        source_ip=str(body["source_ip"]),
        destination_ip=body.get("destination_ip") or "",
        source_port=body.get("source_port"),
        destination_port=body.get("destination_port"),
        protocol=str(body.get("protocol", "TCP")),
        rule_name=str(body["rule"]),
        severity=str(body["severity"]),
        confidence=confidence,
        packet_count=int(body.get("packet_count", 1)),
        evidence=dict(evidence),
    )

    engine = get_detection_engine()
    if engine is not None and hasattr(engine, "annotate_mitre"):
        engine.annotate_mitre(threat)

    prevention = get_prevention_engine()
    if prevention is not None and body.get("auto_block", False):
        threat.blocked = bool(prevention.handle_event(threat))

    explain_engine = get_explain_engine()
    if explain_engine is not None:
        exp = explain_engine.explain(threat)
        explanation_text = exp.plain_english_text
        recommendation = exp.recommendation
    else:
        explanation_text = str(body.get("explanation") or f"Detected {threat.attack_type} from {threat.source_ip}.")
        recommendation = str(body.get("recommendation") or "Review the alert evidence and verify source host activity.")

    repo = get_event_repo()
    if repo is not None:
        repo.insert({
            "event_id": threat.event_id,
            "timestamp": threat.timestamp,
            "attack_type": threat.attack_type,
            "source_ip": threat.source_ip,
            "destination_ip": threat.destination_ip or "",
            "source_port": threat.source_port,
            "destination_port": threat.destination_port,
            "protocol": threat.protocol,
            "rule_name": threat.rule_name,
            "severity": threat.severity,
            "confidence": threat.confidence,
            "packet_count": threat.packet_count,
            "evidence": threat.evidence,
            "explanation": explanation_text,
            "recommendation": recommendation,
            "blocked": threat.blocked,
            "mitre_tactic": threat.mitre_tactic,
            "mitre_technique": threat.mitre_technique,
        })

    stats = get_stats_service()
    if stats is not None:
        stats.invalidate_cache()

    try:
        from backend.api import socketio
        socketio.emit("new_threat", {
            "event_id": threat.event_id,
            "attack_type": threat.attack_type,
            "source_ip": threat.source_ip,
            "severity": threat.severity,
            "confidence": threat.confidence,
            "timestamp": threat.timestamp,
            "blocked": threat.blocked,
            "mitre_tactic": threat.mitre_tactic,
            "mitre_technique": threat.mitre_technique,
            "explanation": explanation_text,
            "recommendation": recommendation,
            "rule_name": threat.rule_name,
            "evidence": threat.evidence,
        })
    except Exception:
        pass

    return success_response(
        data={"received": True, "event_id": event_id, "blocked": threat.blocked},
        message="Detection processed.",
        status_code=201,
    )
