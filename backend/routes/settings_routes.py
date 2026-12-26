"""
settings_routes.py — Live configuration and backup/restore endpoints.

GET  /api/v1/settings
PUT  /api/v1/settings          (live propagation to DetectionEngine & PreventionEngine)
GET  /api/v1/settings/backup   (download ZIP with SHA-256 checksum)
POST /api/v1/settings/restore  (verify SHA-256 and restore settings + config.yaml)
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import zipfile
from datetime import datetime, timezone

from flask import Blueprint, g, request, send_file

from backend.api import dependencies
from backend.api.dependencies import (
    get_config,
    get_detection_engine,
    get_prevention_engine,
    get_stats_service,
)
from backend.middleware.auth_middleware import require_role
from backend.utils.response import error_response, success_response

settings_bp = Blueprint("settings", __name__)

_RESTART_REQUIRED_KEYS = {"network_interface"}
_PROTECTED_SETTINGS_KEYS = {"jwt_secret", "security.jwt_secret"}


@settings_bp.get("/settings")
def get_settings():
    cfg = get_config()
    if cfg is None:
        return error_response("Config service unavailable", 500, "SERVICE_UNAVAILABLE")

    if hasattr(cfg, "as_dict"):
        data = cfg.as_dict()
    else:
        data = {
            "network_interface": cfg.get("network_interface") or "",
            "syn_flood_threshold": cfg.get("syn_flood_threshold") or 100,
            "syn_flood_window": cfg.get("syn_flood_window") or 3,
            "port_scan_threshold": cfg.get("port_scan_threshold") or 20,
            "port_scan_window": cfg.get("port_scan_window") or 10,
            "brute_force_threshold": cfg.get("brute_force_threshold") or 10,
            "brute_force_window": cfg.get("brute_force_window") or 60,
            "icmp_flood_threshold": cfg.get("icmp_flood_threshold") or 100,
            "icmp_flood_window": cfg.get("icmp_flood_window") or 3,
            "slow_http_threshold": cfg.get("slow_http_threshold") or 10,
            "slow_http_window": cfg.get("slow_http_window") or 10,
            "dns_tunnel_window": cfg.get("dns_tunnel_window") or 60,
            "dns_tunnel_label_max_len": cfg.get("dns_tunnel_label_max_len") or 50,
            "dns_tunnel_txt_rate_threshold": cfg.get("dns_tunnel_txt_rate_threshold") or 5,
            "dns_tunnel_entropy_threshold": cfg.get("dns_tunnel_entropy_threshold") or 3.5,
            "block_duration": cfg.get("block_duration") or 120,
            "dashboard_refresh_interval": cfg.get("dashboard_refresh_interval") or 1,
            "rules_enabled": cfg.get("rules_enabled") or {},
            "debug": bool(cfg.get("debug")),
        }

    return success_response(data=data)


@settings_bp.put("/settings")
@require_role("admin", "analyst")
def update_settings():
    body = request.get_json(silent=True)
    if not body or not isinstance(body, dict):
        return error_response("JSON request body required.", 400, "VALIDATION_ERROR")

    cfg = get_config()
    if cfg is None:
        return error_response("Config service unavailable", 500, "SERVICE_UNAVAILABLE")

    invalid = cfg.validate_settings(body)
    if invalid:
        return error_response(
            f"Invalid value(s) for: {', '.join(invalid)}", 422, "VALIDATION_ERROR"
        )
    try:
        cfg.update(body)
    except ValueError as exc:
        return error_response(str(exc), 422, "VALIDATION_ERROR")

    # Propagate changes immediately to live services (no restart needed)
    detection_engine = get_detection_engine()
    if detection_engine is not None and hasattr(detection_engine, "reload_rules"):
        try:
            detection_engine.reload_rules()
        except Exception:
            pass

    prevention_engine = get_prevention_engine()
    if prevention_engine is not None and "block_duration" in body:
        try:
            prevention_engine.set_block_duration(int(body["block_duration"]))
        except Exception:
            pass

    stats_svc = get_stats_service()
    if stats_svc is not None:
        stats_svc.invalidate_cache()

    audit = dependencies.get("audit_service")
    if audit:
        user = getattr(g, "current_user", None) or {}
        audit.log(user.get("sub", "system"), "SETTINGS_UPDATED", "/api/v1/settings", {"keys": sorted(body.keys())})

    restart_needed = [k for k in body if k in _RESTART_REQUIRED_KEYS]
    return success_response(
        data={"restart_required": restart_needed, "applied": True},
        message="Settings updated and applied.",
    )


@settings_bp.get("/settings/backup")
@require_role("admin")
def backup():
    """Export configuration, whitelist, and block history to a verified ZIP archive."""
    settings_repo = dependencies.get("settings_repo")
    block_repo = dependencies.get("block_repo")
    whitelist_repo = dependencies.get("whitelist_repo")

    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    archive_name = f"packetsense_backup_{ts}.zip"
    payloads: dict[str, bytes] = {}

    if settings_repo:
        try:
            raw_settings = {
                k: v for k, v in settings_repo.get_all().items()
                if k not in _PROTECTED_SETTINGS_KEYS
            }
            payloads["settings.json"] = json.dumps(raw_settings, indent=2).encode("utf-8")
        except Exception:
            payloads["settings.json"] = b"{}"

    if block_repo:
        try:
            result = block_repo.get_paginated(page=1, per_page=10000, filters={})
            payloads["blocks.json"] = json.dumps(result["items"], indent=2).encode("utf-8")
        except Exception:
            payloads["blocks.json"] = b"[]"

    if whitelist_repo:
        try:
            payloads["whitelist.json"] = json.dumps(whitelist_repo.get_all(), indent=2).encode("utf-8")
        except Exception:
            payloads["whitelist.json"] = b"[]"

    try:
        cfg_path = os.path.join(os.path.dirname(__file__), "..", "..", "config", "config.yaml")
        with open(cfg_path, "rb") as fh:
            payloads["config.yaml"] = fh.read()
    except Exception:
        payloads["config.yaml"] = b""

    combined = b"".join(payloads[k] for k in sorted(payloads))
    sha256 = hashlib.sha256(combined).hexdigest()
    payloads["checksum.sha256"] = f"{sha256}  combined\n".encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in payloads.items():
            zf.writestr(name, data)

    buf.seek(0)
    return send_file(
        buf,
        mimetype="application/zip",
        as_attachment=True,
        download_name=archive_name,
    )


@settings_bp.post("/settings/restore")
@require_role("admin")
def restore():
    """Verify SHA-256 of an uploaded backup archive and restore configuration."""
    f = request.files.get("file")
    if not f:
        return error_response("file required", 400, "VALIDATION_ERROR")

    confirm = request.form.get("confirm", "false").lower() == "true"
    raw = f.read()
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile:
        return error_response("Invalid ZIP archive", 400, "INVALID_ARCHIVE")

    names = zf.namelist()
    if "checksum.sha256" not in names:
        return error_response("Missing checksum.sha256 in archive", 400, "MISSING_CHECKSUM")

    checksum_line = zf.read("checksum.sha256").decode("utf-8", errors="replace").strip()
    expected_sha = checksum_line.split()[0]
    content_files = [n for n in names if n != "checksum.sha256"]
    combined = b"".join(zf.read(n) for n in sorted(content_files))
    actual_sha = hashlib.sha256(combined).hexdigest()

    if actual_sha != expected_sha:
        return error_response(
            f"Checksum mismatch: expected {expected_sha[:16]}..., got {actual_sha[:16]}...",
            400,
            "CHECKSUM_MISMATCH",
        )

    settings_repo = dependencies.get("settings_repo")

    if not confirm:
        conflicts = []
        if settings_repo and "settings.json" in names:
            try:
                backup_settings = json.loads(zf.read("settings.json"))
                for key, backup_val in backup_settings.items():
                    if key in _PROTECTED_SETTINGS_KEYS:
                        continue
                    current_val = settings_repo.get(key)
                    if current_val is not None and str(current_val) != str(backup_val):
                        conflicts.append({"key": key, "current": current_val, "backup": backup_val})
            except Exception:
                pass
        return success_response(
            {"files": names, "checksum_ok": True, "confirm_required": True, "conflicts": conflicts},
            "Checksum verified. Send confirm=true to commit restore.",
        )

    restored = 0
    if settings_repo and "settings.json" in names:
        try:
            data = json.loads(zf.read("settings.json"))
            for key, val in data.items():
                if key in _PROTECTED_SETTINGS_KEYS:
                    continue
                settings_repo.set(key, val)
                restored += 1
        except Exception as exc:
            return error_response(f"Settings restore failed: {exc}", 500, "RESTORE_FAILED")

    if "config.yaml" in names:
        try:
            import yaml
            cfg_yaml = yaml.safe_load(zf.read("config.yaml").decode("utf-8"))
            cfg = get_config()
            if cfg is not None and isinstance(cfg_yaml, dict):
                valid_updates = {k: v for k, v in cfg_yaml.items() if not cfg.validate_settings({k: v})}
                if valid_updates:
                    cfg.update(valid_updates)
                    engine = get_detection_engine()
                    if engine:
                        engine.reload_rules()
        except Exception:
            pass

    audit = dependencies.get("audit_service")
    if audit:
        user = getattr(g, "current_user", None) or {}
        audit.log(
            user.get("sub", "system"),
            "BACKUP_RESTORED",
            "/api/v1/settings/restore",
            {"files": names, "restored_keys": restored},
        )

    return success_response({"restored_keys": restored}, "Backup restored successfully.")
