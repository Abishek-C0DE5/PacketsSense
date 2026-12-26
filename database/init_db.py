"""Database initialisation — creates tables and seeds default data on first startup."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import create_engine, event, text
from sqlalchemy.orm import Session

from database.schema import Base, DetectionRule, Setting, UserAccount


def _tune_sqlite(engine) -> None:
    """Attach per-connection PRAGMAs for SQLite engines."""
    if engine.url.get_backend_name() != "sqlite":
        return

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_conn, _record):  # noqa: W0612
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA cache_size=-8000")
        cursor.execute("PRAGMA temp_store=MEMORY")
        cursor.close()


_PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent
_DB_PATH: Path = _PROJECT_ROOT / "database" / "netguard.db"
_DB_URL: str = f"sqlite:///{_DB_PATH}"

logger = logging.getLogger("netguard.init_db")

_DEFAULT_RULES: list[dict] = [
    {
        "rule_name": "SYN_FLOOD_001",
        "attack_type": "SYN Flood",
        "threshold": 100,
        "severity": "High",
        "block_duration": 120,
        "enabled": 1,
        "priority": 1,
        "description": (
            "Detects volumetric TCP SYN floods. "
            "Triggers when a single source IP sends >=100 SYN packets within 3 seconds."
        ),
    },
    {
        "rule_name": "PORT_SCAN_001",
        "attack_type": "Port Scan",
        "threshold": 20,
        "severity": "Medium",
        "block_duration": 120,
        "enabled": 1,
        "priority": 2,
        "description": (
            "Detects TCP/UDP port reconnaissance. "
            "Triggers when a single source IP probes >=20 unique destination ports within 10 seconds."
        ),
    },
    {
        "rule_name": "SQL_INJECTION_001",
        "attack_type": "SQL Injection",
        "threshold": 1,
        "severity": "High",
        "block_duration": 120,
        "enabled": 1,
        "priority": 3,
        "description": (
            "Detects SQL injection payloads in plaintext HTTP traffic. "
            "Triggers on matching SQLi signatures in URL path, query string, or body."
        ),
    },
    {
        "rule_name": "BRUTE_FORCE_001",
        "attack_type": "Brute Force",
        "threshold": 10,
        "severity": "Medium",
        "block_duration": 120,
        "enabled": 1,
        "priority": 4,
        "description": (
            "Detects brute-force login attempts against SSH, HTTP, and FTP. "
            "Triggers when a source IP accumulates >=10 attempts within 60 seconds."
        ),
    },
    {
        "rule_name": "ARP_SPOOF_001",
        "attack_type": "ARP Spoofing",
        "threshold": 2,
        "severity": "High",
        "block_duration": 120,
        "enabled": 1,
        "priority": 5,
        "description": (
            "Detects ARP spoofing attacks on the LAN. "
            "Triggers when two or more distinct MAC addresses claim the same IP in ARP replies."
        ),
    },
    {
        "rule_name": "ICMP_FLOOD_001",
        "attack_type": "ICMP Flood",
        "threshold": 100,
        "severity": "High",
        "block_duration": 120,
        "enabled": 1,
        "priority": 6,
        "description": (
            "Detects ICMP Echo Request floods and Smurf broadcast amplification attacks."
        ),
    },
    {
        "rule_name": "SLOW_HTTP_001",
        "attack_type": "Slow HTTP",
        "threshold": 10,
        "severity": "Medium",
        "block_duration": 120,
        "enabled": 1,
        "priority": 7,
        "description": (
            "Detects Slowloris connection-exhaustion attacks holding incomplete HTTP connections open."
        ),
    },
    {
        "rule_name": "DNS_TUNNEL_001",
        "attack_type": "DNS Tunneling",
        "threshold": 5,
        "severity": "Medium",
        "block_duration": 120,
        "enabled": 1,
        "priority": 8,
        "description": (
            "Heuristic detection of covert DNS tunneling via long labels, TXT/NULL volume, and high entropy."
        ),
    },
]

_DEFAULT_SETTINGS: list[dict] = [
    {"key": "network_interface", "value": ""},
    {"key": "syn_flood_threshold", "value": "100"},
    {"key": "syn_flood_window", "value": "3"},
    {"key": "port_scan_threshold", "value": "20"},
    {"key": "port_scan_window", "value": "10"},
    {"key": "brute_force_threshold", "value": "10"},
    {"key": "brute_force_window", "value": "60"},
    {"key": "icmp_flood_threshold", "value": "100"},
    {"key": "icmp_flood_window", "value": "3"},
    {"key": "slow_http_threshold", "value": "10"},
    {"key": "slow_http_window", "value": "10"},
    {"key": "dns_tunnel_window", "value": "60"},
    {"key": "dns_tunnel_label_max_len", "value": "50"},
    {"key": "dns_tunnel_txt_rate_threshold", "value": "5"},
    {"key": "dns_tunnel_entropy_threshold", "value": "3.5"},
    {"key": "block_duration", "value": "120"},
    {"key": "dashboard_refresh_interval", "value": "1"},
    {"key": "rules_enabled", "value": json.dumps({
        "syn_flood": True,
        "port_scan": True,
        "sql_injection": True,
        "brute_force": True,
        "arp_spoof": True,
        "icmp_flood": True,
        "slow_http": True,
        "dns_tunnel": True,
    })},
    {"key": "debug", "value": "false"},
]


def initialize_db(db_url: str | None = None) -> None:
    """Create the PacketSense SQLite database and seed default data (idempotent)."""
    url = db_url or _DB_URL
    logger.info("Initializing database at: %s", url)

    try:
        engine = create_engine(url, connect_args={"check_same_thread": False}, echo=False)
        _tune_sqlite(engine)

        with engine.connect() as conn:
            conn.execute(text("PRAGMA journal_mode=WAL"))
            conn.execute(text("PRAGMA foreign_keys=ON"))
            conn.commit()

        Base.metadata.create_all(engine)
        logger.info("All database tables created or verified.")

        from database.migrate import migrate
        migrate(engine)

        with Session(engine) as session:
            _seed_detection_rules(session)
            _seed_settings(session)
            _seed_admin_user(session)
            session.commit()

        logger.info("Database initialization complete.")

    except Exception as exc:
        logger.critical("Database initialization failed: %s", exc, exc_info=True)
        raise RuntimeError(f"Database initialization failed: {exc}") from exc


def get_engine(db_url: str | None = None):
    """Return a configured SQLAlchemy engine for the PacketSense database."""
    url = db_url or _DB_URL
    engine = create_engine(url, connect_args={"check_same_thread": False}, echo=False)
    _tune_sqlite(engine)
    return engine


def _seed_detection_rules(session: Session) -> None:
    for rule_data in _DEFAULT_RULES:
        existing = session.query(DetectionRule).filter_by(rule_name=rule_data["rule_name"]).first()
        if existing is None:
            session.add(DetectionRule(
                rule_name=rule_data["rule_name"],
                attack_type=rule_data["attack_type"],
                threshold=rule_data["threshold"],
                severity=rule_data["severity"],
                block_duration=rule_data["block_duration"],
                enabled=rule_data["enabled"],
                priority=rule_data["priority"],
                description=rule_data["description"],
            ))
            logger.debug("Seeded detection rule: %s", rule_data["rule_name"])


def _seed_settings(session: Session) -> None:
    now = _utc_now()
    for setting_data in _DEFAULT_SETTINGS:
        existing = session.query(Setting).filter_by(key=setting_data["key"]).first()
        if existing is None:
            session.add(Setting(key=setting_data["key"], value=setting_data["value"], updated_at=now))
            logger.debug("Seeded setting: %s", setting_data["key"])


def _seed_admin_user(session: Session) -> None:
    """Create the default admin account if no users exist yet."""
    if session.query(UserAccount).count() > 0:
        return
    from werkzeug.security import generate_password_hash
    session.add(UserAccount(
        username="admin",
        password_hash=generate_password_hash("Admin@NetGuard1"),
        role="admin",
        created_at=_utc_now(),
        active=1,
    ))
    logger.info("Seeded default admin account 'admin' (change the initial password after first login).")


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
    )
    initialize_db()
    print("PacketSense database initialized successfully.")
