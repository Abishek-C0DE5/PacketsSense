"""Repository for the system_logs table."""

from __future__ import annotations

import json
import logging
from typing import Optional

from database.schema import SystemLog

logger = logging.getLogger("netguard.log_repository")


class LogRepository:
    """CRUD operations for the system_logs table."""

    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    def insert(
        self,
        timestamp: str,
        level: str,
        module: str,
        event: str,
        message: str,
        metadata: Optional[dict] = None,
    ) -> bool:
        try:
            with self._session_factory() as session:
                record = SystemLog(
                    timestamp=timestamp,
                    level=level,
                    module=module,
                    event=event,
                    message=message,
                    meta=json.dumps(metadata) if metadata else None,
                )
                session.add(record)
                session.commit()
                return True
        except Exception as exc:
            logger.error("LogRepository.insert failed: %s", exc)
            return False

    def insert_many(self, records: list[dict]) -> int:
        if not records:
            return 0
        try:
            with self._session_factory() as session:
                session.add_all([
                    SystemLog(
                        timestamp=r["timestamp"],
                        level=r["level"],
                        module=r["module"],
                        event=r["event"],
                        message=r["message"],
                        meta=json.dumps(r["metadata"]) if r.get("metadata") else None,
                    )
                    for r in records
                ])
                session.commit()
                return len(records)
        except Exception as exc:
            logger.error("LogRepository.insert_many failed for batch of %d: %s", len(records), exc)
            return 0

    def get_all(
        self,
        filters: Optional[dict] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict]:
        """Query system log entries with optional filters ordered newest first."""
        try:
            with self._session_factory() as session:
                q = _apply_log_filters(session.query(SystemLog), filters)
                records = (
                    q.order_by(SystemLog.timestamp.desc(), SystemLog.id.desc())
                    .limit(limit)
                    .offset(offset)
                    .all()
                )
                return [_log_to_dict(r) for r in records]
        except Exception as exc:
            logger.error("LogRepository.get_all failed: %s", exc)
            return []

    def count(self, filters: Optional[dict] = None) -> int:
        """Return total count matching the same filter set as get_all()."""
        try:
            with self._session_factory() as session:
                return _apply_log_filters(session.query(SystemLog), filters).count()
        except Exception:
            return 0


def _apply_log_filters(q, filters: Optional[dict]):
    if not filters:
        return q
    if filters.get("level"):
        q = q.filter(SystemLog.level == filters["level"].upper())
    if filters.get("module"):
        q = q.filter(SystemLog.module == filters["module"])
    if filters.get("date"):
        q = q.filter(SystemLog.timestamp.like(f"{filters['date']}%"))
    if filters.get("event"):
        q = q.filter(SystemLog.event.like(f"%{filters['event']}%"))
    return q


def _log_to_dict(record: SystemLog) -> dict:
    metadata = None
    if record.meta:
        try:
            metadata = json.loads(record.meta)
        except Exception:
            metadata = {"raw": record.meta}
    return {
        "id": record.id,
        "timestamp": record.timestamp,
        "level": record.level,
        "module": record.module,
        "event": record.event,
        "message": record.message,
        "metadata": metadata,
    }
