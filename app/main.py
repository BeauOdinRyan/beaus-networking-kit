"""Beau's Networking Kit: a three-part mini SOC.

  Domain Watch    - finds registered look-alike (phishing) domains, live.
  Traffic Analyst - an ML intrusion detector classifying network flows live.
  App Watch       - phishing apps: Play Store look-alikes and APK static analysis.

Run locally:  uvicorn app.main:app --reload
"""
from __future__ import annotations

import asyncio
import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import db
from .apps.routes import router as apps_router
from .config import settings
from .phishing import alerts
from .phishing.routes import router as phishing_router
from .phishing.service import manager
from .phishing.watch import watcher_loop
from .security import SecurityHeadersMiddleware
from .traffic import model as model_mod
from .traffic.hub import hub
from .traffic.routes import router as traffic_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
STARTED = time.time()


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init()
    model_mod.load()
    await hub.start()
    watcher = asyncio.create_task(watcher_loop())
    yield
    watcher.cancel()
    await hub.stop()


app = FastAPI(title="Beau's Networking Kit", version="1.0.0", lifespan=lifespan,
              docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
app.add_middleware(SecurityHeadersMiddleware)
app.include_router(phishing_router)
app.include_router(traffic_router)
app.include_router(apps_router)


@app.get("/api/health")
async def health():
    s = hub.status()
    return {
        "ok": True,
        "uptime_s": round(time.time() - STARTED),
        "model": s["model"],
        "live_capture": s["live"]["enabled"],
        "live_error": s["live"]["error"],
        "active_scans": manager.active_count(),
        "discord_alerts": alerts.enabled(),
    }


@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(settings.static_dir / "index.html")


app.mount("/", StaticFiles(directory=settings.static_dir), name="static")
