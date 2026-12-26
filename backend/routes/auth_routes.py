"""
auth_routes.py — Authentication and user management endpoints.

POST /api/v1/auth/login
POST /api/v1/auth/refresh
POST /api/v1/auth/logout
GET  /api/v1/auth/me
POST /api/v1/auth/users   (admin only)
"""

from __future__ import annotations

from flask import Blueprint, g, request

from backend.api import dependencies
from backend.middleware.auth_middleware import require_role
from backend.utils.response import created_response, error_response, success_response

auth_bp = Blueprint("auth", __name__)


def _auth():
    return dependencies.get("auth_service")


@auth_bp.post("/auth/login")
def login():
    svc = _auth()
    if svc is None:
        return error_response("Authentication service unavailable.", 503, "SERVICE_UNAVAILABLE")

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    totp_code = data.get("totp_code")

    if not username or not password:
        return error_response("username and password required", 400, "VALIDATION_ERROR")

    try:
        tokens = svc.login(username, password, totp_code)
        return success_response(tokens, "Login successful")
    except ValueError as exc:
        code = str(exc)
        if code == "MFA_REQUIRED":
            return error_response("MFA code required", 401, "MFA_REQUIRED")
        if code == "MFA_INVALID":
            return error_response("Invalid MFA code", 401, "MFA_INVALID")
        return error_response("Invalid credentials", 401, "LOGIN_FAILED")


@auth_bp.post("/auth/refresh")
def refresh():
    svc = _auth()
    if svc is None:
        return error_response("Authentication service unavailable.", 503, "SERVICE_UNAVAILABLE")

    data = request.get_json(silent=True) or {}
    token = data.get("refresh_token", "")
    if not token:
        return error_response("refresh_token required", 400, "VALIDATION_ERROR")
    try:
        result = svc.refresh(token)
        return success_response(result)
    except ValueError as exc:
        return error_response(str(exc), 401, "INVALID_TOKEN")


@auth_bp.post("/auth/logout")
def logout():
    svc = _auth()
    raw_token = getattr(g, "raw_token", None)
    if svc and raw_token:
        svc.revoke_token(raw_token)

    data = request.get_json(silent=True) or {}
    refresh_token = data.get("refresh_token")
    if svc and refresh_token:
        svc.revoke_token(refresh_token)

    audit = dependencies.get("audit_service")
    user = getattr(g, "current_user", None)
    if audit and user:
        audit.log(user.get("sub", "unknown"), "LOGOUT", "/api/v1/auth/logout", {})
    return success_response(None, "Logged out")


@auth_bp.get("/auth/me")
def me():
    user = getattr(g, "current_user", None)
    if not user:
        return error_response("Authentication required.", 401, "UNAUTHORIZED")
    return success_response(data={
        "username": user.get("sub", ""),
        "role": user.get("role", "viewer"),
    })


@auth_bp.post("/auth/users")
@require_role("admin")
def create_user():
    svc = _auth()
    if svc is None:
        return error_response("Authentication service unavailable.", 503, "SERVICE_UNAVAILABLE")

    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    role = str(data.get("role", "viewer")).strip()

    if not username or not password:
        return error_response("username and password required", 400, "VALIDATION_ERROR")

    try:
        user = svc.create_user(username, password, role)
        return created_response(user, "User created")
    except ValueError as exc:
        msg = str(exc)
        if "password policy" in msg.lower():
            return error_response(msg, 400, "PASSWORD_POLICY_VIOLATION")
        if msg == "USERNAME_TAKEN":
            return error_response("Username already exists", 409, "USERNAME_TAKEN")
        return error_response(msg, 400, "VALIDATION_ERROR")
