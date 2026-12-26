"""
backend/api/__init__.py — Flask application factory for PacketSense IDPS.

Creates the Flask app, registers core route blueprints, configures CORS,
security middleware, and Flask-SocketIO.
"""

from __future__ import annotations

import logging
import os
import secrets

from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from flask_socketio import SocketIO

from backend.paths import get_resource_root

logger = logging.getLogger("netguard.app")

socketio = SocketIO()


def create_app(config: dict | None = None) -> Flask:
    """Flask application factory."""
    frontend_dir = str(get_resource_root() / "frontend")
    app = Flask(
        __name__,
        static_folder=frontend_dir,
        template_folder=frontend_dir,
    )

    flask_env = os.environ.get("FLASK_ENV", "development").lower()
    env_secret = os.environ.get("SECRET_KEY", "").strip()
    explicit_secret = (config or {}).get("SECRET_KEY", "")

    if explicit_secret:
        app.config["SECRET_KEY"] = explicit_secret
    elif env_secret and env_secret != "change-me-before-production":
        app.config["SECRET_KEY"] = env_secret
    elif flask_env == "production":
        raise RuntimeError(
            "SECRET_KEY must be set to a strong secret when FLASK_ENV=production."
        )
    else:
        app.config["SECRET_KEY"] = secrets.token_hex(32)

    app.json.sort_keys = False

    if config:
        app.config.update(config)

    raw_origins = os.environ.get("ALLOWED_ORIGINS", "*").strip()
    origins = [o.strip() for o in raw_origins.split(",") if o.strip()] or ["*"]
    CORS(app, resources={r"/api/*": {"origins": origins}})

    async_mode = app.config.get("SOCKETIO_ASYNC_MODE") or os.environ.get("SOCKETIO_ASYNC_MODE", "eventlet")
    socketio.init_app(
        app,
        async_mode=async_mode,
        cors_allowed_origins="*" if origins == ["*"] else origins,
        logger=False,
        engineio_logger=False,
    )

    # Request lifecycle hooks:
    # 1. Input sanitisation & length validation
    # 2. JWT bearer authentication (when JWT_AUTH_ENABLED)
    # 3. API-key authentication (when NETGUARD_API_KEY is set and not JWT-authenticated)
    # 4. Sliding-window rate limiting
    from backend.middleware.security_headers import add_security_headers, sanitise_and_validate
    from backend.middleware.auth_middleware import jwt_required_hook
    from backend.middleware.auth import check_api_key
    from backend.middleware.rate_limiter import RateLimiter

    limiter = RateLimiter()
    app.before_request(sanitise_and_validate)
    app.before_request(jwt_required_hook)
    app.before_request(check_api_key)
    app.before_request(limiter.check)
    app.after_request(add_security_headers)

    frontend_dir = os.path.join(os.path.dirname(__file__), "..", "..", "frontend")

    def _is_api(req) -> bool:
        return req.path.startswith("/api/")

    @app.errorhandler(404)
    def handle_404(_exc):
        if _is_api(request):
            return jsonify({
                "success": False,
                "error": "Resource not found.",
                "error_code": "NOT_FOUND",
            }), 404
        return send_from_directory(frontend_dir, "404.html"), 404

    @app.errorhandler(500)
    def handle_500(_exc):
        logger.error("500 error", exc_info=True)
        if _is_api(request):
            return jsonify({
                "success": False,
                "error": "An internal error occurred.",
                "error_code": "INTERNAL_ERROR",
            }), 500
        return send_from_directory(frontend_dir, "500.html"), 500

    @app.errorhandler(Exception)
    def handle_unhandled(exc: Exception):
        logger.error("Unhandled exception", exc_info=True)
        if _is_api(request):
            return jsonify({
                "success": False,
                "error": "An internal error occurred.",
                "error_code": "INTERNAL_ERROR",
            }), 500
        return send_from_directory(frontend_dir, "500.html"), 500

    _register_blueprints(app)
    _register_frontend_routes(app, frontend_dir)

    logger.info("Flask application created.")
    return app


def _register_blueprints(app: Flask) -> None:
    """Register all core API route blueprints under /api/v1."""
    from backend.routes.health_routes import health_bp
    from backend.routes.monitor_routes import monitor_bp
    from backend.routes.detection_routes import detection_bp
    from backend.routes.block_routes import block_bp
    from backend.routes.whitelist_routes import whitelist_bp
    from backend.routes.dashboard_routes import dashboard_bp
    from backend.routes.stats_routes import stats_bp
    from backend.routes.evidence_routes import evidence_bp
    from backend.routes.logs_routes import logs_bp
    from backend.routes.settings_routes import settings_bp
    from backend.routes.timeline_routes import timeline_bp
    from backend.routes.analytics_routes import analytics_bp
    from backend.routes.export_routes import export_bp
    from backend.routes.lan_devices_routes import lan_devices_bp
    from backend.routes.reset_routes import reset_bp
    from backend.routes.auth_routes import auth_bp
    from backend.routes.audit_routes import audit_bp

    prefix = "/api/v1"
    for bp in (
        health_bp,
        monitor_bp,
        detection_bp,
        block_bp,
        whitelist_bp,
        dashboard_bp,
        stats_bp,
        evidence_bp,
        logs_bp,
        settings_bp,
        timeline_bp,
        analytics_bp,
        export_bp,
        lan_devices_bp,
        reset_bp,
        auth_bp,
        audit_bp,
    ):
        app.register_blueprint(bp, url_prefix=prefix)

    logger.info("Core route blueprints registered under %s.", prefix)


def _register_frontend_routes(app: Flask, frontend_dir: str) -> None:
    """Serve frontend HTML pages and static assets."""

    @app.route("/")
    def index():
        return send_from_directory(frontend_dir, "index.html")

    @app.route("/login")
    def login_page():
        return send_from_directory(frontend_dir, "login.html")

    @app.route("/timeline")
    def timeline_page():
        return send_from_directory(frontend_dir, "timeline.html")

    @app.route("/analytics")
    def analytics_page():
        return send_from_directory(frontend_dir, "analytics.html")

    @app.route("/<path:filename>")
    def frontend_static(filename):
        return send_from_directory(frontend_dir, filename)
