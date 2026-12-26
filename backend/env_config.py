"""
env_config.py — Single source of truth for PacketSense environment variables.

Loads `.env` from the project root (if present) via python-dotenv and returns
an immutable EnvConfig snapshot of process-level configuration.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv


def _bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class EnvConfig:
    """Immutable snapshot of process-level environment configuration."""

    # Logging
    log_level: str = "INFO"

    # Database
    database_url: str = ""

    # API server
    flask_env: str = "development"
    flask_host: str = "0.0.0.0"
    flask_port: int = 5000
    allowed_origins: str = "*"
    socketio_async_mode: str = ""

    # TLS (both must be set to enable HTTPS)
    tls_cert_file: str = ""
    tls_key_file: str = ""

    # Auth / security middleware
    netguard_api_key: str = ""
    require_auth_for_reads: bool = False
    trust_proxy_headers: bool = False


def load_env(project_root: Path | None = None) -> EnvConfig:
    """Load `.env` (if present) and read all supported environment variables."""
    default_db = ""
    if project_root is not None:
        env_file = project_root / ".env"
        if env_file.is_file():
            load_dotenv(env_file, override=False)
        default_db = f"sqlite:///{project_root}/database/netguard.db"

    return EnvConfig(
        log_level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        database_url=os.environ.get("DATABASE_URL", default_db),
        flask_env=os.environ.get("FLASK_ENV", "development").lower(),
        flask_host=os.environ.get("FLASK_HOST", "0.0.0.0"),
        flask_port=int(os.environ.get("FLASK_PORT", "5000")),
        allowed_origins=os.environ.get("ALLOWED_ORIGINS", "*"),
        socketio_async_mode=os.environ.get("SOCKETIO_ASYNC_MODE", ""),
        tls_cert_file=os.environ.get("TLS_CERT_FILE", ""),
        tls_key_file=os.environ.get("TLS_KEY_FILE", ""),
        netguard_api_key=os.environ.get("NETGUARD_API_KEY", ""),
        require_auth_for_reads=_bool("REQUIRE_AUTH_FOR_READS", False),
        trust_proxy_headers=_bool("TRUST_PROXY_HEADERS", False),
    )
