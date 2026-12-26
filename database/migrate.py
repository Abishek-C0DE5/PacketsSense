"""
migrate.py — Idempotent database migrations for PacketSense IDPS.

Called from init_db.initialize_db() on every startup; all operations inspect
existing columns/tables before applying changes.
"""

from __future__ import annotations

import logging

from sqlalchemy import inspect, text

logger = logging.getLogger("netguard.migrate")


def migrate(engine) -> None:
    """Run all pending schema migrations against `engine` (idempotent)."""
    with engine.connect() as conn:
        _add_columns_blocked_ips(conn, engine)
        _add_columns_events(conn, engine)
        _ensure_auth_tables(conn)
        conn.commit()
    logger.info("Database migration complete.")


def _existing_columns(engine, table: str) -> set[str]:
    inspector = inspect(engine)
    return {c["name"] for c in inspector.get_columns(table)} if table in inspector.get_table_names() else set()


def _add_columns_blocked_ips(conn, engine) -> None:
    existing = _existing_columns(engine, "blocked_ips")
    additions = [
        ("block_type", "VARCHAR(20) DEFAULT 'ip'"),
        ("threat_score", "INTEGER DEFAULT 0"),
        ("operator_id", "VARCHAR(100) DEFAULT 'system'"),
        ("audit_entry_id", "INTEGER DEFAULT NULL"),
    ]
    for col, definition in additions:
        if col not in existing:
            conn.execute(text(f"ALTER TABLE blocked_ips ADD COLUMN {col} {definition}"))
            logger.info("blocked_ips: added column %s", col)


def _add_columns_events(conn, engine) -> None:
    existing = _existing_columns(engine, "events")
    additions = [
        ("mitre_tactic", "VARCHAR(100) DEFAULT ''"),
        ("mitre_technique", "VARCHAR(20) DEFAULT ''"),
    ]
    for col, definition in additions:
        if col not in existing:
            conn.execute(text(f"ALTER TABLE events ADD COLUMN {col} {definition}"))
            logger.info("events: added column %s", col)


def _ensure_auth_tables(conn) -> None:
    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS user_accounts (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            username        VARCHAR(100) UNIQUE NOT NULL,
            password_hash   VARCHAR(256) NOT NULL,
            role            VARCHAR(20) NOT NULL DEFAULT 'viewer',
            mfa_secret      VARCHAR(64),
            mfa_enabled     INTEGER NOT NULL DEFAULT 0,
            created_at      VARCHAR(30) NOT NULL,
            last_login      VARCHAR(30),
            active          INTEGER NOT NULL DEFAULT 1
        )
    """))

    conn.execute(text("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp       VARCHAR(30) NOT NULL,
            username        VARCHAR(100) NOT NULL,
            action          VARCHAR(100) NOT NULL,
            resource_path   VARCHAR(500) NOT NULL,
            detail_json     TEXT
        )
    """))
