"""
auth_middleware.py — JWT authentication and RBAC for PacketSense IDPS.

Provides the before_request JWT verification hook and the @require_role decorator.
"""

from __future__ import annotations

import functools
import logging

from flask import current_app, g, jsonify, request

logger = logging.getLogger("netguard.auth_middleware")

_PUBLIC_PREFIXES = (
    "/api/v1/auth/login",
    "/api/v1/auth/refresh",
    "/api/v1/health",
    "/api/v1/status",
    "/api/v1/interfaces",
    "/api/v1/monitor/interfaces",
    "/socket.io",
)

_PUBLIC_METHODS = ("OPTIONS",)


def _auth_service():
    from backend.api import dependencies
    return dependencies.get("auth_service")


def _audit_service():
    from backend.api import dependencies
    return dependencies.get("audit_service")


def jwt_required_hook():
    """
    Validate Bearer JWT on non-public `/api/*` paths when `JWT_AUTH_ENABLED` is True.

    Sets `g.current_user` to the decoded JWT payload on success.
    """
    path = request.path
    method = request.method

    if method in _PUBLIC_METHODS:
        return None
    if not path.startswith("/api/"):
        return None
    if any(path.startswith(p) for p in _PUBLIC_PREFIXES):
        return None
    if not current_app.config.get("JWT_AUTH_ENABLED"):
        return None

    auth_header = request.headers.get("Authorization", "")
    svc = _auth_service()

    if not auth_header.startswith("Bearer "):
        return jsonify({
            "success": False,
            "error": "Authentication token required.",
            "error_code": "UNAUTHORIZED",
        }), 401

    token = auth_header[7:].strip()
    if svc is None:
        logger.error("auth_service unavailable; denying request to %s", path)
        return jsonify({
            "success": False,
            "error": "Authentication service unavailable.",
            "error_code": "SERVICE_UNAVAILABLE",
        }), 503

    try:
        payload = svc.validate_token(token)
        g.current_user = payload
        g.raw_token = token
    except ValueError as exc:
        return jsonify({
            "success": False,
            "error": str(exc),
            "error_code": "UNAUTHORIZED",
        }), 401

    return None


def require_role(*roles: str):
    """Route decorator enforcing RBAC against `g.current_user['role']`."""
    def decorator(fn):
        @functools.wraps(fn)
        def wrapper(*args, **kwargs):
            user = getattr(g, "current_user", None)
            if user is None:
                return jsonify({
                    "success": False,
                    "error": "UNAUTHORIZED",
                    "message": "Authentication required.",
                    "error_code": "UNAUTHORIZED",
                }), 401
            if user.get("role") not in roles:
                audit = _audit_service()
                if audit:
                    audit.log(
                        user.get("sub", "unknown"),
                        "FORBIDDEN",
                        request.path,
                        {"method": request.method, "required_roles": list(roles)},
                    )
                return jsonify({
                    "success": False,
                    "error": "FORBIDDEN",
                    "message": "Insufficient permissions for this action.",
                    "error_code": "FORBIDDEN",
                }), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator
