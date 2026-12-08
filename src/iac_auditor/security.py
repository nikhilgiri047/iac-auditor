"""Authentication, authorization and rate limiting."""

from __future__ import annotations

import hmac
import threading
import time
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, Optional, Tuple

from fastapi import Header, HTTPException, Request, status

from .config import settings

ROLE_RANK = {"viewer": 1, "admin": 2}


@dataclass(frozen=True)
class Actor:
    name: str
    role: str

    def allows(self, minimum: str) -> bool:
        return ROLE_RANK.get(self.role, 0) >= ROLE_RANK.get(minimum, 99)


def _match(key: Optional[str]) -> Optional[Actor]:
    if not key:
        return None
    # Constant-time comparison so key material cannot be probed via timing.
    if settings.admin_key and hmac.compare_digest(key, settings.admin_key):
        return Actor("admin-key", "admin")
    if settings.viewer_key and hmac.compare_digest(key, settings.viewer_key):
        return Actor("viewer-key", "viewer")
    return None


def authenticate(api_key: Optional[str]) -> Optional[Actor]:
    if settings.auth_disabled:
        return Actor("local-dev", "admin")
    return _match(api_key)


async def require_viewer(
    request: Request, x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")
) -> Actor:
    actor = authenticate(x_api_key)
    if actor is None:
        if settings.allow_anonymous_reads and request.method in ("GET", "HEAD"):
            return Actor("anonymous", "viewer")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing or invalid X-API-Key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    return actor


async def require_admin(
    request: Request, x_api_key: Optional[str] = Header(default=None, alias="X-API-Key")
) -> Actor:
    actor = authenticate(x_api_key)
    if actor is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing or invalid X-API-Key",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    if not actor.allows("admin"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="admin role required")
    return actor


class RateLimiter:
    """In-process sliding-window limiter keyed by client IP.

    Good enough for a single instance; behind a shared cache this class is the
    single seam to replace with a Redis fixed-window counter.
    """

    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self.limit = limit
        self.window = window_seconds
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key: str) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and now - bucket[0] > self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False, 0
            bucket.append(now)
            return True, self.limit - len(bucket)

    def reset(self) -> None:  # pragma: no cover - test helper
        with self._lock:
            self._hits.clear()


limiter = RateLimiter(settings.rate_limit_per_minute)
