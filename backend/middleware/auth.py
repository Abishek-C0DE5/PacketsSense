"""
backend/middleware/auth.py — API key authentication before_request hook.

Authenticates mutating HTTP requests (POST, PUT, DELETE, PATCH) using a shared
secret in the X-API-Key header when NETGUARD_API_KEY is configured. Read-only
GET requests pass by default unless REQUIRE_AUTH_FOR_READS=true.

Requests already authenticated via JWT Bearer token, Socket.IO paths, and
JWT login/refresh endpoints pass through cleanly.
"""

from __future__ import annotations

import hmac
import os

from flask import Response, g, request

from backend.utils.response import error_response

_MUTATING = {"POST", "PUT", "DELETE", "PATCH"}
_AUTH_EXEMPT_PATHS = ("/socket.io/", "/api/v1/auth/login", "/api/v1/auth/refresh")


def check_api_key() -> Response | None:
    """Flask before_request hook — enforce X-API-Key auth when configured."""
    if any(request.path.startswith(prefix) for prefix in _AUTH_EXEMPT_PATHS):
        return None

    # If the request was already authenticated via a valid JWT Bearer token, allow it
    if getattr(g, "current_user", None) is not None:
        return None

    require_reads = os.environ.get("REQUIRE_AUTH_FOR_READS", "false").lower() == "true"
    method_needs_auth = request.method in _MUTATING
    read_needs_auth = require_reads and request.method == "GET"

    if not (method_needs_auth or read_needs_auth):
        return None

    key = os.environ.get("NETGUARD_API_KEY", "")
    if not key:
        return None

    provided = request.headers.get("X-API-Key", "")
    if not hmac.compare_digest(provided, key):
        return error_response("Valid X-API-Key header required.", 401, "UNAUTHORIZED")

    return None
