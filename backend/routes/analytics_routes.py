"""
analytics_routes.py — Time-bucketed detection analytics endpoint.

GET /analytics?period=<hourly|daily|weekly>
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from flask import Blueprint, request

from backend.api.dependencies import get_event_repo
from backend.utils.response import error_response, success_response

analytics_bp = Blueprint("analytics", __name__)


def _compute_analytics(event_repo, period: str) -> dict:
    now = datetime.now(timezone.utc)

    if period == "hourly":
        num_buckets, delta = 24, timedelta(hours=1)
        fmt = "%Y-%m-%dT%H:00"
    elif period == "weekly":
        num_buckets, delta = 4, timedelta(weeks=1)
        fmt = "%G-W%V"
    else:
        num_buckets, delta = 7, timedelta(days=1)
        fmt = "%Y-%m-%d"

    window_start = now - delta * num_buckets
    all_events = event_repo.get_all(filters={}, limit=10000, offset=0)

    period_events: list[tuple[datetime, dict]] = []
    for e in all_events:
        try:
            ts = datetime.fromisoformat(e["timestamp"].replace("Z", "+00:00"))
            if ts >= window_start:
                period_events.append((ts, e))
        except (ValueError, TypeError, AttributeError):
            pass

    bucket_labels: list[str] = []
    bucket_bounds: list[tuple[str, datetime, datetime]] = []
    for i in range(num_buckets - 1, -1, -1):
        b_start = now - delta * (i + 1)
        label = b_start.strftime(fmt)
        bucket_labels.append(label)
        bucket_bounds.append((label, b_start, b_start + delta))

    bucket_counts: dict[str, int] = defaultdict(int)
    bucket_breakdown: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    for ts, e in period_events:
        assigned = False
        for label, b_start, b_end in bucket_bounds:
            if b_start <= ts < b_end:
                bucket_counts[label] += 1
                bucket_breakdown[label][e.get("attack_type") or "Unknown"] += 1
                assigned = True
                break
        if not assigned and bucket_labels:
            last_label = bucket_labels[-1]
            bucket_counts[last_label] += 1
            bucket_breakdown[last_label][e.get("attack_type") or "Unknown"] += 1

    buckets = [
        {
            "bucket": label,
            "count": bucket_counts[label],
            "breakdown": dict(bucket_breakdown[label]),
        }
        for label in bucket_labels
    ]

    top_ip_counts: dict[str, int] = defaultdict(int)
    severity_counts: dict[str, int] = defaultdict(int)
    protocol_counts: dict[str, int] = defaultdict(int)
    blocked_count = 0
    detected_count = 0

    for _, e in period_events:
        top_ip_counts[e.get("source_ip") or "unknown"] += 1
        severity_counts[e.get("severity") or "Unknown"] += 1
        protocol_counts[e.get("protocol") or "Unknown"] += 1
        if e.get("blocked"):
            blocked_count += 1
        else:
            detected_count += 1

    top_ips = sorted(
        [{"source_ip": ip, "count": cnt} for ip, cnt in top_ip_counts.items()],
        key=lambda x: x["count"],
        reverse=True,
    )[:10]

    return {
        "period": period if period in ("hourly", "daily", "weekly") else "daily",
        "buckets": buckets,
        "top_ips": top_ips,
        "severity_counts": dict(severity_counts),
        "protocol_counts": dict(protocol_counts),
        "total_events": len(period_events),
        "blocked_count": blocked_count,
        "detected_count": detected_count,
    }


@analytics_bp.get("/analytics")
def get_analytics():
    repo = get_event_repo()
    if repo is None:
        return error_response("Event repository unavailable.", 500, "SERVICE_UNAVAILABLE")

    period = request.args.get("period", "daily")
    data = _compute_analytics(repo, period)
    return success_response(data=data)
