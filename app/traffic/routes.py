from __future__ import annotations

import asyncio
import hmac
import io
import time
import zipfile
from collections import Counter

import pandas as pd
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import FileResponse, Response
from pydantic import BaseModel, Field

from ..config import BASE_DIR, settings
from ..security import RateLimiter, _bearer, client_ip
from ..sse import sse_response
from . import model as model_mod
from .features import canonical_column
from .hub import hub, mask_ip

router = APIRouter(prefix="/api", tags=["traffic"])
upload_limiter = RateLimiter(20, 600)
session_limiter = RateLimiter(10, 3600)

FAMILY_MAP = [  # original CICIDS2017 labels → the 7 families the model knows
    ("benign", "BENIGN"), ("portscan", "PortScan"), ("patator", "BruteForce"),
    ("brute force", "WebAttack"), ("web attack", "WebAttack"), ("xss", "WebAttack"),
    ("sql", "WebAttack"), ("bot", "Bot"), ("infiltration", "Infiltration"),
    ("dos", "DoS"), ("heartbleed", "DoS"), ("bruteforce", "BruteForce"), ("webattack", "WebAttack"),
]


def to_family(label: str) -> str | None:
    low = str(label).strip().lower()
    for needle, fam in FAMILY_MAP:
        if needle in low:
            return fam
    return None


def _detector():
    det = model_mod.get()
    if det is None:
        raise HTTPException(503, model_mod.error() or "Model not loaded")
    return det


@router.get("/traffic/status")
async def status():
    s = hub.status()
    s["channels"] = {k: c.stats() for k, c in hub.channels.items()}
    return s


@router.get("/traffic/stream")
async def stream(request: Request, channel: str = "replay"):
    if channel not in hub.channels:
        if channel.startswith("s-"):
            raise HTTPException(404, "That session has ended. Create a new connection code.")
        raise HTTPException(400, "channel must be 'live' or 'replay'")
    if channel.startswith("s-"):
        hub.touch(channel[2:])
    q = hub.subscribe(channel)
    return sse_response(request, q, on_close=lambda: hub.unsubscribe(channel, q))


@router.get("/model/metrics")
async def metrics():
    det = _detector()
    return det.metrics


@router.get("/traffic/sample.csv")
async def sample_csv():
    path = settings.model_dir / "sample_flows.csv"
    if not path.exists():
        raise HTTPException(404, "Sample not generated yet (run ml/train.py)")
    return FileResponse(path, media_type="text/csv", filename="bnk_sample_flows.csv")


@router.post("/traffic/analyse")
async def analyse(request: Request):
    det = _detector()
    ok, retry = upload_limiter.check(client_ip(request))
    if not ok:
        raise HTTPException(429, f"Too many uploads. Try again in {retry}s.")
    declared = int(request.headers.get("content-length") or 0)
    if declared > settings.max_upload_bytes:
        raise HTTPException(413, "File too large (max 8 MB).")
    body = await request.body()
    if len(body) > settings.max_upload_bytes:
        raise HTTPException(413, "File too large (max 8 MB).")
    if not body.strip():
        raise HTTPException(400, "The file is empty.")

    def work() -> dict:
        started = time.monotonic()
        try:
            df = pd.read_csv(io.BytesIO(body), low_memory=False, nrows=20_000)
        except Exception:
            raise HTTPException(400, "Could not read that as CSV.")
        df.columns = [canonical_column(str(c)) for c in df.columns]
        missing = [f for f in det.features if f not in df.columns]
        if missing:
            raise HTTPException(400, {"msg": f"{len(missing)} required feature columns are missing.",
                                      "missing": missing[:40]})
        X = model_mod.clean(df[det.features])
        preds = det.predict_df(X)
        labels = [p["label"] for p in preds]
        truth = [to_family(v) for v in df["Label"]] if "Label" in df.columns else None
        result = {
            "rows": len(df),
            "by_label": dict(Counter(labels)),
            "alerts": sum(1 for p in preds if p["label"] != "BENIGN"
                          and p["confidence"] >= settings.alert_confidence),
            "mean_confidence": round(sum(p["confidence"] for p in preds) / len(preds), 4) if preds else 0,
            "has_truth": truth is not None,
            "classes": det.classes,
            "results": [],
        }
        if truth is not None:
            pairs = [(t, p) for t, p in zip(truth, labels) if t is not None]
            result["accuracy"] = round(sum(t == p for t, p in pairs) / len(pairs), 4) if pairs else None
            cm = Counter(pairs)
            result["confusion"] = [[t, p, n] for (t, p), n in cm.items()]
        for i, p in enumerate(preds[:500]):
            row = {"row": i + 1, **p,
                   "duration_ms": round(float(X.iloc[i]["Flow Duration"]) / 1000, 2),
                   "packets": int(X.iloc[i]["Total Fwd Packets"] + X.iloc[i]["Total Backward Packets"])}
            if truth is not None:
                row["truth"] = truth[i]
            result["results"].append(row)
        result["seconds"] = round(time.monotonic() - started, 3)
        return result

    return await asyncio.to_thread(work)


class AgentFlow(BaseModel):
    features: dict[str, float]
    src: str = ""
    dst: str = ""
    sport: int = 0
    dport: int = 0
    proto: str = "TCP"
    packets: int = 0
    bytes: int = 0
    duration_ms: float = 0.0


class AgentBatch(BaseModel):
    agent: str = Field(default="laptop", max_length=40)
    flows: list[AgentFlow] = Field(max_length=500)


# ---- visitor sessions: watch your own computer's traffic -------------------------
@router.post("/traffic/sessions")
async def create_session(request: Request):
    ok, retry = session_limiter.check(client_ip(request))
    if not ok:
        raise HTTPException(429, f"Too many connection codes. Try again in {retry // 60 + 1} min.")
    s = hub.create_session()
    if s is None:
        raise HTTPException(503, "The server is at its session limit. Try again later.")
    return {"id": s.id, "token": s.token, **s.info()}


@router.get("/traffic/sessions/{session_id}")
async def session_info(session_id: str):
    s = hub.touch(session_id)
    if not s:
        raise HTTPException(404, "Session not found or expired")
    return s.info()


@router.delete("/traffic/sessions/{session_id}")
async def end_session(session_id: str):
    hub.end_session(session_id)
    return {"ended": True}


AGENT_FILES = ["agent/bnk_agent.py", "app/__init__.py", "app/traffic/__init__.py",
               "app/traffic/flows.py", "app/traffic/capture.py"]
AGENT_README = """Beau's Networking Kit agent
============================

Captures network flows on THIS computer and streams flow statistics (addresses,
ports, sizes, timings; never packet contents) to the site, where they are
classified live in your private session.

1. Install Python 3.10+ and, on Windows, Npcap (https://npcap.com).
2. In this folder:  pip install -r requirements.txt
3. Run the command shown on the site (Windows: in a terminal opened
   "as Administrator"; macOS/Linux: prefix it with sudo).
4. Ctrl+C stops it.

List your network interfaces with:  python agent/bnk_agent.py --list

Only run it on networks you own or are allowed to monitor.
"""


@router.get("/agent/bnk-agent.zip")
async def agent_zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for rel in AGENT_FILES:
            z.write(BASE_DIR / rel, f"bnk-agent/{rel}")
        z.writestr("bnk-agent/requirements.txt", "scapy>=2.6\nhttpx>=0.27\n")
        z.writestr("bnk-agent/README.txt", AGENT_README)
    return Response(buf.getvalue(), media_type="application/zip",
                    headers={"Content-Disposition": 'attachment; filename="bnk-agent.zip"'})


@router.post("/traffic/ingest")
async def ingest(batch: AgentBatch, request: Request):
    token = _bearer(request)
    session = hub.session_for_token(token)
    owner = bool(settings.ingest_token) and hmac.compare_digest(token, settings.ingest_token)
    if not session and not owner:
        raise HTTPException(401, "Invalid or expired agent token. Create a new connection code on the site.")
    _detector()
    if session:
        if not session.allow(len(batch.flows)):
            raise HTTPException(429, "Too many flows per minute for one session.")
        session.last_push = time.time()
        session.flows += len(batch.flows)
        session.agent = batch.agent
    for f in batch.flows:
        # Owner flows go to the public live feed, so addresses are truncated;
        # a session is private to the visitor whose computer it is.
        src, dst = (f.src, f.dst) if session else (mask_ip(f.src), mask_ip(f.dst))
        meta = {"src": src[:45], "dst": dst[:45], "sport": f.sport, "dport": f.dport,
                "proto": f.proto[:4], "packets": f.packets, "bytes": f.bytes,
                "duration_ms": f.duration_ms, "direction": "agent", "end": "agent",
                "agent": batch.agent, "started": time.time()}
        hub.submit(f.features, meta, "agent", session.channel if session else "live")
    return {"accepted": len(batch.flows), "session": bool(session)}
