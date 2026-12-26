"""
backend/middleware/rate_limiter.py — Sliding-window rate limiter.

Enforces sliding-window caps on `/api/*` paths:
  - Per-IP auth endpoints (`/api/v1/auth/`): 20 req / 60 s (brute-force protection)
  - Per-IP general API:                     120 req / 60 s
  - Per-authenticated-user general API:     300 req / 60 s

Static files and Socket.IO are not rate-limited. Returns HTTP 429 + Retry-After
when a window is exceeded.
"""

from __future__ import annotations

import logging
import math
import os
import threading
import time
from collections import defaultdict, deque

from flask import Response, g, jsonify, request

logger = logging.getLogger("netguard.rate_limiter")


class RateLimiter:
    """In-process sliding-window rate limiter (per-IP, per-IP auth, and per-user)."""

    _IP_WINDOW = 60
    _IP_MAX = 120
    _IP_MAX_AUTH = 20

    _USER_WINDOW = 60
    _USER_MAX_DEFAULT = 300
    _USER_MAX_AUTH = 20

    _EXEMPT = {"/api/v1/health", "/api/v1/dashboard/live", "/api/v1/status"}

    def __init__(self) -> None:
        self._ip_windows: dict[str, deque] = defaultdict(deque)
        self._auth_ip_windows: dict[str, deque] = defaultdict(deque)
        self._user_windows: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()
        self._last_prune = 0.0

    def check(self) -> Response | None:
        """Evaluate rate limits; return None to allow or 429 Response to deny."""
        try:
            path = request.path
            if not path.startswith("/api/"):
                return None
            if path in self._EXEMPT:
                return None

            now = time.monotonic()
            self._prune_stale(now)

            ip = self._client_ip()

            # Dedicated brute-force rate limit on /api/v1/auth/* per client IP
            if path.startswith("/api/v1/auth/"):
                auth_result = self._check_window(
                    self._auth_ip_windows, ip, now, self._IP_WINDOW, self._IP_MAX_AUTH
                )
                if auth_result is not None:
                    return auth_result

            # General per-IP limit
            ip_result = self._check_window(
                self._ip_windows, ip, now, self._IP_WINDOW, self._IP_MAX
            )
            if ip_result is not None:
                return ip_result

            # Per-authenticated-user limit
            user = getattr(g, "current_user", None)
            if user:
                username = user.get("sub", "")
                if username:
                    user_max = self._user_limit_for_path(path)
                    user_result = self._check_window(
                        self._user_windows, username, now, self._USER_WINDOW, user_max
                    )
                    if user_result is not None:
                        return user_result

            return None
        except Exception:
            logger.error("Rate limiter error", exc_info=True)
            return None

    def _user_limit_for_path(self, path: str) -> int:
        if path.startswith("/api/v1/auth/"):
            return self._USER_MAX_AUTH
        return self._USER_MAX_DEFAULT

    def _check_window(
        self,
        store: dict[str, deque],
        key: str,
        now: float,
        window: int,
        max_req: int,
    ) -> Response | None:
        cutoff = now - window
        with self._lock:
            dq = store[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()
            dq.append(now)
            count = len(dq)
            oldest = dq[0] if dq else now

        if count > max_req:
            retry_after = max(1, math.ceil(oldest + window - now))
            resp = jsonify({
                "success": False,
                "error": f"Rate limit exceeded. Retry after {retry_after}s.",
                "error_code": "RATE_LIMIT_EXCEEDED",
            })
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            logger.warning(
                "Rate limit hit for %s (%d/%d req in %ds)",
                key,
                count,
                max_req,
                window,
            )
            return resp
        return None

    def _prune_stale(self, now: float) -> None:
        if now - self._last_prune < self._IP_WINDOW:
            return
        self._last_prune = now
        cutoff = now - self._IP_WINDOW
        with self._lock:
            for store in (self._ip_windows, self._auth_ip_windows, self._user_windows):
                stale = [k for k, dq in store.items() if not dq or dq[-1] <= cutoff]
                for k in stale:
                    store.pop(k, None)

    def _client_ip(self) -> str:
        trust_proxy = os.environ.get("TRUST_PROXY_HEADERS", "false").lower() == "true"
        if trust_proxy:
            forwarded = request.headers.get("X-Forwarded-For", "").strip()
            if forwarded:
                return forwarded.split(",")[0].strip()
        return request.remote_addr or "unknown"
