"""Generic background jobs whose progress is streamed to the browser (SSE).

A tab that connects late gets every earlier event replayed, then live ones.
"""
from __future__ import annotations

import asyncio
import logging
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable

log = logging.getLogger("bnk.jobs")
KEEP_S = 30 * 60


@dataclass
class Job:
    id: str
    kind: str
    events: list[tuple[str, Any]] = field(default_factory=list)
    subscribers: set[asyncio.Queue] = field(default_factory=set)
    done: bool = False
    finished_at: float = 0.0
    result: Any = None
    error: str | None = None


class JobManager:
    def __init__(self, max_concurrent: int = 2) -> None:
        self.jobs: dict[str, Job] = {}
        self.max_concurrent = max_concurrent
        self._sem: asyncio.Semaphore | None = None

    def start(self, kind: str, fn: Callable[[Callable[[str, Any], None]], Awaitable[Any]],
              timeout: float = 240, expected: type[Exception] = ValueError) -> Job:
        now = time.time()
        for k in [k for k, j in self.jobs.items() if j.done and now - j.finished_at > KEEP_S]:
            del self.jobs[k]
        if self._sem is None:
            self._sem = asyncio.Semaphore(self.max_concurrent)
        job = Job(id=secrets.token_urlsafe(9), kind=kind)
        self.jobs[job.id] = job
        asyncio.create_task(self._run(job, fn, timeout, expected))
        return job

    def emit(self, job: Job, event: str, data: Any) -> None:
        job.events.append((event, data))
        for q in list(job.subscribers):
            q.put_nowait((event, data))

    async def _run(self, job, fn, timeout, expected) -> None:
        assert self._sem is not None
        if self._sem.locked():
            self.emit(job, "log", {"msg": "Waiting for a free worker…", "level": "warn"})
        async with self._sem:
            try:
                job.result = await asyncio.wait_for(fn(lambda e, d: self.emit(job, e, d)), timeout)
                self.emit(job, "done", job.result)
            except asyncio.TimeoutError:
                job.error = "Timed out"
            except expected as exc:
                job.error = str(exc)
            except Exception as exc:  # pragma: no cover
                log.exception("job %s failed", job.id)
                job.error = f"Failed: {type(exc).__name__}: {str(exc)[:160]}"
            finally:
                if job.error:
                    self.emit(job, "error", {"msg": job.error})
                job.done = True
                job.finished_at = time.time()
                for q in list(job.subscribers):
                    q.put_nowait(None)

    def subscribe(self, job_id: str) -> asyncio.Queue | None:
        job = self.jobs.get(job_id)
        if not job:
            return None
        q: asyncio.Queue = asyncio.Queue()
        for item in job.events:
            q.put_nowait(item)
        if job.done:
            q.put_nowait(None)
        else:
            job.subscribers.add(q)
        return q

    def unsubscribe(self, job_id: str, q: asyncio.Queue) -> None:
        job = self.jobs.get(job_id)
        if job:
            job.subscribers.discard(q)
