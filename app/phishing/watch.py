"""Daily watchlist: rescan each watched domain and alert only on NEW look-alikes.

The first scan of a domain is the baseline: everything already registered is
recorded as known, without alerting (otherwise day one is a wall of noise).
"""
from __future__ import annotations

import asyncio
import logging
import time

from .. import db
from ..config import settings
from . import alerts
from .service import manager

log = logging.getLogger("bnk.watch")


async def run_watch(watch: dict) -> str:
    """Start a scan for a watched domain; diff and alert when it finishes."""
    state = manager.start(watch["domain"], source="watch")
    db.update_watch(watch["id"], last_run=time.time(), last_scan_id=state.id)
    asyncio.create_task(_finish(watch["id"], state))
    return state.id


async def _finish(watch_id: int, state) -> None:
    result = await manager.wait(state)
    watch = db.get_watch(watch_id)
    if not result or not watch:
        return
    current = {f["domain"]: f for f in result["findings"]}
    known = set(watch["known"])
    if watch["baseline_done"]:
        new = [current[d] for d in current if d not in known]
        for f in sorted(new, key=lambda x: -x["score"]):
            alert_id = db.add_alert(watch["domain"], f["domain"], f["score"], f["level"], f)
            if await alerts.alert_new_lookalike(watch["domain"], f):
                db.mark_notified(alert_id)
        log.info("watch %s: %d new look-alikes", watch["domain"], len(new))
    db.update_watch(watch_id, known=known | set(current), baseline_done=1)


async def watcher_loop() -> None:
    interval = settings.watch_interval_hours * 3600
    await asyncio.sleep(20)  # let the app finish starting
    while True:
        try:
            now = time.time()
            for w in db.watchlist():
                if not w["last_run"] or now - w["last_run"] >= interval:
                    await run_watch(w)
                    await asyncio.sleep(5)
        except Exception:  # pragma: no cover
            log.exception("watcher loop error")
        await asyncio.sleep(60)
