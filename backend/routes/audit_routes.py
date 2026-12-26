"""audit_routes.py — Read-only admin audit log endpoint."""

from __future__ import annotations

from flask import Blueprint, request

from backend.api import dependencies
from backend.middleware.auth_middleware import require_role
from backend.utils.response import error_response, success_response

audit_bp = Blueprint("audit", __name__)


@audit_bp.get("/audit")
@require_role("admin")
def get_audit():
    try:
        page = max(1, int(request.args.get("page", 1)))
        per_page = min(100, max(1, int(request.args.get("per_page", 50))))
    except (ValueError, TypeError):
        return error_response("Invalid pagination params", 400, "INVALID_PAGINATION_PARAMS")

    audit_svc = dependencies.get("audit_service")
    if audit_svc is None:
        return error_response("Audit service unavailable.", 503, "SERVICE_UNAVAILABLE")

    result = audit_svc.get_paginated(page, per_page)
    return success_response(result)
