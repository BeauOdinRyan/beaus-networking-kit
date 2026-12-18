from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from .. import db
from ..config import settings
from ..security import RateLimiter, client_ip, require_admin
from ..sse import sse_response
from . import alerts
from .netsafe import normalise_domain
from .service import manager
from .watch import run_watch

router = APIRouter(prefix="/api", tags=["domain-watch"])
limiter = RateLimiter(settings.scan_rate_limit, settings.scan_rate_window)


class ScanRequest(BaseModel):
    domain: str


class WatchRequest(BaseModel):
    domain: str


def _domain_or_400(raw: str) -> str:
    try:
        return normalise_domain(raw)
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/scans")
async def create_scan(body: ScanRequest, request: Request):
    domain = _domain_or_400(body.domain)
    cached = db.recent_scan_for(domain, settings.scan_cache_minutes * 60)
    if cached:
        return {"id": cached["id"], "domain": domain, "cached": True}
    ok, retry = limiter.check(client_ip(request))
    if not ok:
        raise HTTPException(429, f"Scan limit reached. Try again in {retry // 60 + 1} min.")
    if manager.active_count() >= settings.max_concurrent_scans * 3:
        raise HTTPException(503, "The scanner is very busy right now. Try again in a minute.")
    state = manager.start(domain)
    return {"id": state.id, "domain": domain, "cached": False}


@router.get("/scans/{scan_id}/events")
async def scan_events(scan_id: str, request: Request):
    sub = manager.subscribe(scan_id)
    if sub is None:
        # Finished long ago: the client should load the stored result instead.
        if db.get_scan(scan_id):
            raise HTTPException(410, "Scan finished; load it from /api/scans/{id}")
        raise HTTPException(404, "Unknown scan")
    state, q = sub
    return sse_response(request, q, on_close=lambda: manager.unsubscribe(scan_id, q))


@router.get("/scans/{scan_id}")
async def get_scan(scan_id: str):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Unknown scan")
    live = manager.scans.get(scan_id)
    scan["live"] = bool(live and not live.done)
    return scan


# ---- watchlist (public read, owner write) ----------------------------------

@router.get("/watchlist")
async def get_watchlist():
    rows = db.watchlist()
    return {"items": [{"id": r["id"], "domain": r["domain"], "added_at": r["added_at"],
                       "last_run": r["last_run"], "last_scan_id": r["last_scan_id"],
                       "known": len(r["known"]), "alerts": r["alert_count"],
                       "baseline_done": bool(r["baseline_done"])} for r in rows],
            "interval_hours": settings.watch_interval_hours,
            "discord": alerts.enabled(),
            "owner_enabled": bool(settings.admin_token)}


@router.post("/watchlist", dependencies=[Depends(require_admin)])
async def add_watch(body: WatchRequest):
    domain = _domain_or_400(body.domain)
    if db.one("SELECT id FROM watchlist WHERE domain=?", (domain,)):
        raise HTTPException(409, "Already on the watchlist")
    watch_id = db.add_watch(domain)
    scan_id = await run_watch(db.get_watch(watch_id))
    return {"id": watch_id, "domain": domain, "scan_id": scan_id}


@router.delete("/watchlist/{watch_id}", dependencies=[Depends(require_admin)])
async def delete_watch(watch_id: int):
    db.remove_watch(watch_id)
    return {"ok": True}


@router.post("/watchlist/{watch_id}/run", dependencies=[Depends(require_admin)])
async def run_now(watch_id: int):
    w = db.get_watch(watch_id)
    if not w:
        raise HTTPException(404, "Unknown watch")
    return {"scan_id": await run_watch(w)}


@router.get("/alerts")
async def get_alerts(limit: int = 50):
    return {"items": db.alerts(max(1, min(limit, 200)))}


@router.get("/owner/check", dependencies=[Depends(require_admin)])
async def owner_check():
    return {"ok": True}


@router.post("/owner/test-alert", dependencies=[Depends(require_admin)])
async def test_alert():
    if not alerts.enabled():
        raise HTTPException(400, "DISCORD_WEBHOOK_URL is not configured on the server.")
    ok = await alerts.send_discord("Beau's Networking Kit test alert",
                                   "If you can read this, Domain Watch alerts are wired up.", "low")
    return {"ok": ok}
