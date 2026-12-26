"""Repository for the blocked_ips table."""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

from database.schema import BlockedIP, Event

logger = logging.getLogger("netguard.block_repository")


class BlockRepository:
    """CRUD operations for the blocked_ips table."""

    def __init__(self, session_factory) -> None:
        self._session_factory = session_factory

    def insert(self, record_data: dict) -> bool:
        """Insert a new block record. Returns True on success."""
        try:
            with self._session_factory() as session:
                raw_event_id = record_data.get("event_id")
                event_id: Optional[str] = None
                if raw_event_id:
                    exists = session.query(Event.event_id).filter_by(event_id=raw_event_id).first()
                    if exists is not None:
                        event_id = raw_event_id

                record = BlockedIP(
                    event_id=event_id,
                    ip_address=record_data["ip_address"],
                    blocked_at=record_data["blocked_at"],
                    expires_at=record_data["expires_at"],
                    reason=record_data.get("reason", ""),
                    active=1,
                    block_type=record_data.get("block_type", "ip"),
                    threat_score=int(record_data.get("threat_score", 0)),
                    operator_id=record_data.get("operator_id", "system"),
                    audit_entry_id=record_data.get("audit_entry_id"),
                )
                session.add(record)
                session.commit()
                return True
        except Exception as exc:
            logger.error("BlockRepository.insert failed: %s", exc, exc_info=True)
            return False

    def get_active(self, ip_address: str) -> Optional[dict]:
        """Return the active block record for an IP, or None."""
        try:
            with self._session_factory() as session:
                record = (
                    session.query(BlockedIP)
                    .filter_by(ip_address=ip_address, active=1)
                    .first()
                )
                return _block_to_dict(record) if record else None
        except Exception as exc:
            logger.error("BlockRepository.get_active(%s) failed: %s", ip_address, exc)
            return None

    def get_all_active(self) -> list[dict]:
        """Return all currently active block records."""
        try:
            with self._session_factory() as session:
                records = (
                    session.query(BlockedIP)
                    .filter_by(active=1)
                    .order_by(BlockedIP.blocked_at.desc())
                    .all()
                )
                return [_block_to_dict(r) for r in records]
        except Exception as exc:
            logger.error("BlockRepository.get_all_active failed: %s", exc)
            return []

    def count_active(self) -> int:
        """Return count of currently active blocks."""
        try:
            with self._session_factory() as session:
                return session.query(BlockedIP).filter_by(active=1).count()
        except Exception:
            return 0

    def count_today(self) -> int:
        """Return total blocks created today (UTC date), active or expired."""
        try:
            today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
            with self._session_factory() as session:
                return session.query(BlockedIP).filter(BlockedIP.blocked_at.like(f"{today}%")).count()
        except Exception:
            return 0

    def get_for_event(self, event_id: str, ip_address: Optional[str] = None) -> Optional[dict]:
        """Return the block record linked to `event_id` (or most recent block for `ip_address`)."""
        try:
            with self._session_factory() as session:
                record = (
                    session.query(BlockedIP)
                    .filter_by(event_id=event_id)
                    .order_by(BlockedIP.blocked_at.desc())
                    .first()
                )
                if record is None and ip_address:
                    record = (
                        session.query(BlockedIP)
                        .filter_by(ip_address=ip_address)
                        .order_by(BlockedIP.blocked_at.desc())
                        .first()
                    )
                return _block_to_dict(record) if record else None
        except Exception as exc:
            logger.error("BlockRepository.get_for_event(%s) failed: %s", event_id, exc)
            return None

    def set_inactive(self, ip_address: str) -> bool:
        """Mark all active blocks for an IP as inactive."""
        try:
            with self._session_factory() as session:
                records = (
                    session.query(BlockedIP)
                    .filter_by(ip_address=ip_address, active=1)
                    .all()
                )
                now = _utc_now()
                for r in records:
                    r.active = 0
                    r.unblock_time = now
                session.commit()
                return True
        except Exception as exc:
            logger.error("BlockRepository.set_inactive(%s) failed: %s", ip_address, exc)
            return False

    def deactivate_all(self) -> int:
        """Mark every active block inactive. Returns the number of rows updated."""
        try:
            with self._session_factory() as session:
                now = _utc_now()
                rows = session.query(BlockedIP).filter_by(active=1).all()
                for r in rows:
                    r.active = 0
                    r.unblock_time = now
                session.commit()
                return len(rows)
        except Exception as exc:
            logger.error("BlockRepository.deactivate_all failed: %s", exc)
            raise

    def extend_expiry(self, ip_address: str, new_expires_at: str) -> bool:
        """Extend the expiry time of the active block for an IP."""
        try:
            with self._session_factory() as session:
                record = (
                    session.query(BlockedIP)
                    .filter_by(ip_address=ip_address, active=1)
                    .first()
                )
                if record:
                    record.expires_at = new_expires_at
                    session.commit()
                return True
        except Exception as exc:
            logger.error("BlockRepository.extend_expiry(%s) failed: %s", ip_address, exc)
            return False

    def get_expired(self) -> list[dict]:
        """Return all active blocks whose expires_at has passed."""
        try:
            now = _utc_now()
            with self._session_factory() as session:
                records = (
                    session.query(BlockedIP)
                    .filter(BlockedIP.active == 1, BlockedIP.expires_at <= now)
                    .all()
                )
                return [_block_to_dict(r) for r in records]
        except Exception as exc:
            logger.error("BlockRepository.get_expired failed: %s", exc)
            return []

    def is_blocked(self, ip_address: str) -> bool:
        return self.get_active(ip_address) is not None

    def get_by_id(self, block_id: int) -> Optional[dict]:
        try:
            with self._session_factory() as session:
                record = session.query(BlockedIP).filter_by(id=block_id).first()
                return _block_to_dict(record) if record else None
        except Exception as exc:
            logger.error("BlockRepository.get_by_id(%s) failed: %s", block_id, exc)
            return None

    def get_history(self, ip: str, page: int = 1, per_page: int = 20) -> dict:
        try:
            offset = (page - 1) * per_page
            with self._session_factory() as session:
                total = session.query(BlockedIP).filter_by(ip_address=ip).count()
                records = (
                    session.query(BlockedIP)
                    .filter_by(ip_address=ip)
                    .order_by(BlockedIP.blocked_at.desc())
                    .offset(offset)
                    .limit(per_page)
                    .all()
                )
                return {
                    "items": [_block_to_dict(r) for r in records],
                    "total": total,
                    "page": page,
                    "per_page": per_page,
                }
        except Exception as exc:
            logger.error("BlockRepository.get_history(%s) failed: %s", ip, exc)
            return {"items": [], "total": 0, "page": page, "per_page": per_page}

    def get_paginated(self, page: int = 1, per_page: int = 20, filters: Optional[dict] = None) -> dict:
        try:
            per_page = min(per_page, 100)
            offset = (page - 1) * per_page
            filters = filters or {}
            with self._session_factory() as session:
                q = session.query(BlockedIP)
                if filters.get("ip"):
                    q = q.filter(BlockedIP.ip_address.contains(filters["ip"]))
                status = filters.get("status")
                if status == "active":
                    q = q.filter(BlockedIP.active == 1)
                elif status == "inactive":
                    q = q.filter(BlockedIP.active == 0)
                if filters.get("date_from"):
                    q = q.filter(BlockedIP.blocked_at >= filters["date_from"])
                if filters.get("date_to"):
                    q = q.filter(BlockedIP.blocked_at <= filters["date_to"])
                total = q.count()
                records = q.order_by(BlockedIP.blocked_at.desc()).offset(offset).limit(per_page).all()
                return {
                    "items": [_block_to_dict(r) for r in records],
                    "total": total,
                    "page": page,
                    "per_page": per_page,
                }
        except Exception as exc:
            logger.error("BlockRepository.get_paginated failed: %s", exc)
            return {"items": [], "total": 0, "page": page, "per_page": per_page}


def _block_to_dict(record: BlockedIP) -> dict:
    return {
        "id": record.id,
        "event_id": record.event_id,
        "ip_address": record.ip_address,
        "blocked_at": record.blocked_at,
        "expires_at": record.expires_at,
        "unblock_time": record.unblock_time,
        "reason": record.reason,
        "active": bool(record.active),
        "block_type": getattr(record, "block_type", "ip"),
        "threat_score": getattr(record, "threat_score", 0),
        "operator_id": getattr(record, "operator_id", "system"),
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
