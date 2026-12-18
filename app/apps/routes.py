from __future__ import annotations

import asyncio
import os
import re
import tempfile

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..config import settings
from ..jobs import JobManager
from ..security import RateLimiter, client_ip
from ..sse import sse_response
from . import apk as apk_mod
from . import playstore
from .sample_apk import build_apk

router = APIRouter(prefix="/api/apps", tags=["app-watch"])
jobs = JobManager(max_concurrent=2)
apk_limiter = RateLimiter(10, 600)
search_limiter = RateLimiter(6, 600)
MAX_APK = 80 * 1024 * 1024
COUNTRIES = {"gb", "us", "ie", "au", "ca", "in", "de", "fr", "es", "it", "nl", "br", "mx", "za", "ng", "sg"}


def _limit(limiter: RateLimiter, request: Request) -> None:
    ok, retry = limiter.check(client_ip(request))
    if not ok:
        raise HTTPException(429, f"Too many requests. Try again in {retry // 60 + 1} min.")


def _analyse_file(path: str, cleanup: bool):
    async def run(emit):
        try:
            return await asyncio.to_thread(apk_mod.inspect, path, emit)
        finally:
            if cleanup:
                try:
                    os.unlink(path)
                except OSError:
                    pass
    return run


@router.post("/apk")
async def upload_apk(request: Request):
    _limit(apk_limiter, request)
    declared = int(request.headers.get("content-length") or 0)
    if declared > MAX_APK:
        raise HTTPException(413, "APK too large (max 80 MB).")
    tmp_dir = settings.data_dir / "uploads"
    tmp_dir.mkdir(exist_ok=True)
    fd, path = tempfile.mkstemp(suffix=".apk", dir=tmp_dir)
    size = 0
    try:
        with os.fdopen(fd, "wb") as fh:
            async for chunk in request.stream():
                size += len(chunk)
                if size > MAX_APK:
                    raise HTTPException(413, "APK too large (max 80 MB).")
                fh.write(chunk)
    except BaseException:
        os.unlink(path)
        raise
    if size < 100:
        os.unlink(path)
        raise HTTPException(400, "That file is empty or far too small to be an APK.")
    job = jobs.start("apk", _analyse_file(path, cleanup=True), timeout=180, expected=ValueError)
    return {"job_id": job.id, "bytes": size}


@router.post("/apk/demo")
async def demo_apk(request: Request):
    """Analyse a synthetic, code-free 'fake banking app' built on the fly."""
    _limit(apk_limiter, request)
    tmp_dir = settings.data_dir / "uploads"
    tmp_dir.mkdir(exist_ok=True)
    fd, path = tempfile.mkstemp(suffix=".apk", dir=tmp_dir)
    with os.fdopen(fd, "wb") as fh:
        fh.write(await asyncio.to_thread(build_apk))
    job = jobs.start("apk", _analyse_file(path, cleanup=True), timeout=180, expected=ValueError)
    return {"job_id": job.id, "demo": True}


class SearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=40)
    country: str = "gb"


@router.post("/search")
async def search(body: SearchRequest, request: Request):
    q = re.sub(r"\s+", " ", body.query).strip()
    if not re.fullmatch(r"[\w .&'+-]{2,40}", q):
        raise HTTPException(400, "Use a brand name like “PayPal” or “Monzo”.")
    country = body.country.lower() if body.country.lower() in COUNTRIES else "gb"
    _limit(search_limiter, request)
    job = jobs.start("search", lambda emit: playstore.search_lookalikes(q, country, emit),
                     timeout=200, expected=(ValueError, RuntimeError))
    return {"job_id": job.id, "query": q, "country": country}


@router.get("/jobs/{job_id}/events")
async def job_events(job_id: str, request: Request):
    q = jobs.subscribe(job_id)
    if q is None:
        raise HTTPException(404, "Unknown or expired job")
    return sse_response(request, q, on_close=lambda: jobs.unsubscribe(job_id, q))


@router.get("/brands")
async def brand_list():
    from .brands import BRANDS
    return {"brands": sorted(BRANDS), "countries": sorted(COUNTRIES)}
