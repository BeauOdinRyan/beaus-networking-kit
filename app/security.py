"""Security plumbing: headers, client IP, rate limiting, token auth."""
from __future__ import annotations

import hmac
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request
from starlette.middleware.base import BaseHTTPMiddleware

from .config import settings

CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: https://play-lh.googleusercontent.com; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        h = response.headers
        if settings.frame_ancestors:
            h.setdefault("Content-Security-Policy",
                         CSP.replace("frame-ancestors 'none'", f"frame-ancestors {settings.frame_ancestors}"))
        else:
            h.setdefault("Content-Security-Policy", CSP)
            h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "no-referrer")
        h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        if not settings.frame_ancestors:
            h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        if request.url.path.startswith("/api/"):
            h.setdefault("Cache-Control", "no-store")
        return response


def client_ip(request: Request) -> str:
    if settings.trust_proxy:
        fwd = request.headers.get("x-forwarded-for", "")
        if fwd:
            # The right-most entry is the one our own proxy appended.
            return fwd.split(",")[-1].strip()
    return request.client.host if request.client else "unknown"


class RateLimiter:
    """Sliding-window limiter, in memory (fine for a single instance)."""

    def __init__(self, limit: int, window_s: float) -> None:
        self.limit = limit
        self.window = window_s
        self.hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str) -> tuple[bool, int]:
        now = time.monotonic()
        q = self.hits[key]
        while q and now - q[0] > self.window:
            q.popleft()
        if len(q) >= self.limit:
            return False, int(self.window - (now - q[0])) + 1
        q.append(now)
        return True, 0


def _bearer(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""


def require_admin(request: Request) -> None:
    if not settings.admin_token:
        raise HTTPException(403, "Owner actions are disabled on this server (no ADMIN_TOKEN set).")
    if not hmac.compare_digest(_bearer(request), settings.admin_token):
        raise HTTPException(401, "Owner token required.")


def require_ingest(request: Request) -> None:
    if not settings.ingest_token:
        raise HTTPException(403, "Agent ingest is disabled on this server (no INGEST_TOKEN set).")
    if not hmac.compare_digest(_bearer(request), settings.ingest_token):
        raise HTTPException(401, "Invalid agent token.")
