"""Lightweight in-memory sliding-window rate limiters for local deployment."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict, Literal, Optional

from fastapi import Depends, HTTPException, Request, status

from app.core.config import Settings, get_settings
from app.core.deps import get_current_user
from app.models.user import User

HeavyScope = Literal["splunk", "validation", "simulation"]


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def check(
        self,
        key: str,
        max_requests: int,
        window_seconds: int,
        detail: str = "Too many requests. Please retry later.",
    ) -> None:
        if max_requests <= 0 or window_seconds <= 0:
            return
        now = time.monotonic()
        cutoff = now - float(window_seconds)
        with self._lock:
            bucket = self._hits[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= max_requests:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=detail,
                )
            bucket.append(now)


login_rate_limiter = SlidingWindowRateLimiter()
heavy_rate_limiter = SlidingWindowRateLimiter()


def reset_rate_limiters() -> None:
    """Clear all in-memory rate-limit counters (used by tests)."""
    login_rate_limiter.reset()
    heavy_rate_limiter.reset()


def client_rate_limit_key(
    request: Request,
    scope: str = "login",
    actor: Optional[str] = None,
) -> str:
    host = request.client.host if request.client else "unknown"
    if actor:
        return f"{scope}:{actor}:{host}"
    return f"{scope}:{host}"


def heavy_rate_limit(scope: HeavyScope) -> Callable[..., None]:
    """Dependency factory throttling heavy Splunk, validation, and simulation endpoints."""

    def _guard(
        request: Request,
        settings: Settings = Depends(get_settings),
        current_user: User = Depends(get_current_user),
    ) -> None:
        limits = {
            "splunk": (
                settings.rate_limit_splunk_max_requests,
                settings.rate_limit_splunk_window_seconds,
                "Too many Splunk API requests. Please retry later.",
            ),
            "validation": (
                settings.rate_limit_validation_max_requests,
                settings.rate_limit_validation_window_seconds,
                "Too many validation execution requests. Please retry later.",
            ),
            "simulation": (
                settings.rate_limit_simulation_max_requests,
                settings.rate_limit_simulation_window_seconds,
                "Too many simulation execution requests. Please retry later.",
            ),
        }
        max_req, window_sec, detail = limits[scope]
        heavy_rate_limiter.check(
            key=client_rate_limit_key(request, scope=scope, actor=current_user.username),
            max_requests=max_req,
            window_seconds=window_sec,
            detail=detail,
        )

    return _guard
