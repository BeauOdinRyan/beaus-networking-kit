"""Runs scans in the background and fans their events out to any number of
browser tabs. A tab that connects late gets every earlier event replayed."""
from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Any

from .. import db
from ..config import settings
from .scanner import run_scan

log = logging.getLogger("bnk.scans")
KEEP_FINISHED_S = 30 * 60


@dataclass
class ScanState:
    id: str
    domain: str
    source: str
    events: list[tuple[str, Any]] = field(default_factory=list)
    subscribers: set[asyncio.Queue] = field(default_factory=set)
    done: bool = False
    finished_at: float = 0.0
    result: dict | None = None
    task: asyncio.Task | None = None


class ScanManager:
    def __init__(self) -> None:
        self.scans: dict[str, ScanState] = {}
        self.sem: asyncio.Semaphore | None = None

    def _sem(self) -> asyncio.Semaphore:
        if self.sem is None:
            self.sem = asyncio.Semaphore(settings.max_concurrent_scans)
        return self.sem

    def active_count(self) -> int:
        return sum(1 for s in self.scans.values() if not s.done)

    def start(self, domain: str, source: str = "web") -> ScanState:
        self._gc()
        scan_id = secrets.token_urlsafe(9)
        state = ScanState(id=scan_id, domain=domain, source=source)
        self.scans[scan_id] = state
        db.create_scan(scan_id, domain, source)
        state.task = asyncio.create_task(self._run(state))
        return state

    def _emit(self, state: ScanState, event: str, data: Any) -> None:
        state.events.append((event, data))
        for q in list(state.subscribers):
            q.put_nowait((event, data))

    async def _run(self, state: ScanState) -> None:
        sem = self._sem()
        if sem.locked():
            self._emit(state, "queued", {"msg": "Waiting for a free scanner slot"})
            self._emit(state, "log", {"msg": "Scanner busy, you are in the queue", "level": "warn"})
        async with sem:
            try:
                result = await asyncio.wait_for(
                    run_scan(state.domain, lambda e, d: self._emit(state, e, d)), timeout=360)
                for f in result["findings"]:
                    db.save_finding(state.id, f)
                s = result["summary"]
                db.update_scan(state.id, status="done", finished_at=time.time(), total=s["total"],
                               checked=s["checked"], registered=s["registered"])
                state.result = result
                self._emit(state, "done", s)
            except asyncio.TimeoutError:
                db.update_scan(state.id, status="error", error="Scan timed out", finished_at=time.time())
                self._emit(state, "error", {"msg": "Scan timed out after 6 minutes"})
            except Exception as exc:  # pragma: no cover - surfaced to the UI
                log.exception("scan %s failed", state.id)
                db.update_scan(state.id, status="error", error=str(exc)[:300], finished_at=time.time())
                self._emit(state, "error", {"msg": "Scan failed: " + type(exc).__name__})
            finally:
                state.done = True
                state.finished_at = time.time()
                for q in list(state.subscribers):
                    q.put_nowait(None)

    def subscribe(self, scan_id: str) -> tuple[ScanState, asyncio.Queue] | None:
        state = self.scans.get(scan_id)
        if not state:
            return None
        q: asyncio.Queue = asyncio.Queue()
        for item in state.events:
            q.put_nowait(item)
        if state.done:
            q.put_nowait(None)
        else:
            state.subscribers.add(q)
        return state, q

    def unsubscribe(self, scan_id: str, q: asyncio.Queue) -> None:
        state = self.scans.get(scan_id)
        if state:
            state.subscribers.discard(q)

    async def wait(self, state: ScanState) -> dict | None:
        if state.task:
            await state.task
        return state.result

    def _gc(self) -> None:
        now = time.time()
        for sid in [k for k, s in self.scans.items() if s.done and now - s.finished_at > KEEP_FINISHED_S]:
            del self.scans[sid]


manager = ScanManager()
