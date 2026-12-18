"""Traffic hub: classifies flows and streams them to browsers.

Channels:
  live   - real flows captured on this server's interface (plus any flows the
           owner's laptop agent pushes in with INGEST_TOKEN).
  s-<id> - a private channel per visitor session: a visitor creates a session,
           runs the agent on their own computer with its one-off token and
           watches their own flows. Nobody else can see it; it is deleted after
           two hours without activity.
  replay - held-out CICIDS2017 test flows played back as a realistic scenario
           (quiet stretches, then attack bursts), so there is always something
           to watch and the true label can be shown next to the prediction.
"""
from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import secrets
import itertools
import logging
import random
import time
from collections import Counter, deque
from typing import Any

import pandas as pd

from ..config import settings
from . import model as model_mod
from .capture import Capture
from .flows import Flow

log = logging.getLogger("bnk.hub")
BUCKET_S = 10
TIMELINE_BUCKETS = 60  # 10 minutes
SESSION_IDLE_S = 2 * 3600
MAX_SESSIONS = 300
KEY_FEATURES = ["Flow Duration", "Total Fwd Packets", "Total Backward Packets",
                "Total Length of Fwd Packets", "Total Length of Bwd Packets",
                "Flow IAT Mean", "Fwd Packet Length Max", "Init_Win_bytes_forward",
                "Init_Win_bytes_backward", "Flow Packets/s"]


def mask_ip(ip: str) -> str:
    """Public site: never show full visitor addresses."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "?"
    if addr.version == 4:
        a, b, *_ = ip.split(".")
        return f"{a}.{b}.x.x"
    parts = addr.exploded.split(":")
    return f"{parts[0]}:{parts[1]}::x"


class Channel:
    def __init__(self, name: str) -> None:
        self.name = name
        self.subscribers: set[asyncio.Queue] = set()
        self.recent: deque[dict] = deque(maxlen=120)
        self.total = 0
        self.alerts = 0
        self.by_label: Counter = Counter()
        self.timeline: deque[dict] = deque(maxlen=TIMELINE_BUCKETS)
        self.started = time.time()

    def record(self, ev: dict) -> None:
        self.total += 1
        self.by_label[ev["label"]] += 1
        if ev["alert"]:
            self.alerts += 1
        self.recent.append(ev)
        bucket = int(ev["ts"] // BUCKET_S) * BUCKET_S
        if not self.timeline or self.timeline[-1]["t"] != bucket:
            self.timeline.append({"t": bucket, "normal": 0, "attack": 0})
        self.timeline[-1]["attack" if ev["label"] != "BENIGN" else "normal"] += 1

    def stats(self) -> dict:
        now = time.time()
        last_min = sum(1 for e in self.recent if now - e["ts"] <= 60)
        return {"channel": self.name, "total": self.total, "alerts": self.alerts,
                "by_label": dict(self.by_label), "per_min": last_min,
                "timeline": list(self.timeline), "since": self.started}

    def publish(self, event: str, data: Any) -> None:
        for q in list(self.subscribers):
            if q.qsize() < 500:  # slow client: drop rather than grow forever
                q.put_nowait((event, data))


class Session:
    def __init__(self) -> None:
        self.id = secrets.token_urlsafe(12)
        self.token = "bnk_" + secrets.token_urlsafe(24)
        self.created = time.time()
        self.last_seen = self.created
        self.last_push = 0.0
        self.flows = 0
        self.agent = ""
        self.window: deque[tuple[float, int]] = deque()

    @property
    def channel(self) -> str:
        return f"s-{self.id}"

    def allow(self, n: int, per_min: int = 6000) -> bool:
        now = time.time()
        while self.window and now - self.window[0][0] > 60:
            self.window.popleft()
        if sum(c for _, c in self.window) + n > per_min:
            return False
        self.window.append((now, n))
        return True

    def info(self) -> dict:
        now = time.time()
        return {"id": self.id, "flows": self.flows, "agent": self.agent or None,
                "connected": now - self.last_push < 25, "last_push": self.last_push or None,
                "expires_in": int(SESSION_IDLE_S - (now - self.last_seen))}


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


class TrafficHub:
    def __init__(self) -> None:
        self.channels = {"live": Channel("live"), "replay": Channel("replay")}
        self.capture: Capture | None = None
        self.capture_error: str | None = None
        self.pending: list[tuple[dict, dict, str]] = []  # (features, meta, source)
        self.ids = itertools.count(1)
        self.loop: asyncio.AbstractEventLoop | None = None
        self.tasks: list[asyncio.Task] = []
        self.replay_pool: pd.DataFrame | None = None
        self.sessions: dict[str, Session] = {}
        self.session_by_token: dict[str, str] = {}  # sha256(token) -> session id

    # ---- lifecycle ---------------------------------------------------------------
    async def start(self) -> None:
        self.loop = asyncio.get_running_loop()
        if settings.capture_iface:
            try:
                cap = Capture(settings.capture_iface, settings.capture_filter, self._from_thread,
                              settings.flow_idle_timeout, settings.flow_active_timeout)
                await asyncio.to_thread(cap.start)
                self.capture = cap
            except Exception as exc:
                self.capture_error = str(exc)[:300]
                log.warning("live capture unavailable: %s", exc)
        self.tasks.append(asyncio.create_task(self._classify_loop()))
        self.tasks.append(asyncio.create_task(self._stats_loop()))
        if model_mod.get() is not None:
            self.tasks.append(asyncio.create_task(self._replay_loop()))

    async def stop(self) -> None:
        for t in self.tasks:
            t.cancel()
        if self.capture:
            self.capture.stop()

    def status(self) -> dict:
        cap = self.capture
        return {
            "live": {
                "enabled": cap is not None,
                "configured": bool(settings.capture_iface),
                "iface": settings.capture_iface or None,
                "error": self.capture_error,
                "packets": cap.packets if cap else 0,
                "active_flows": len(cap.tracker.flows) if cap else 0,
                "since": cap.started_at if cap else None,
                "agent_ingest": bool(settings.ingest_token),
            },
            "model": {"loaded": model_mod.get() is not None, "error": model_mod.error()},
        }

    # ---- intake ------------------------------------------------------------------
    def _from_thread(self, flow: Flow) -> None:
        if self.loop:
            self.loop.call_soon_threadsafe(self.submit, flow.features(), self._meta(flow), "capture")

    def _meta(self, flow: Flow) -> dict:
        m = flow.meta()
        local = self.capture.local_ips if self.capture else set()
        inbound = m["dst"] in local or m["src"] not in local
        m["direction"] = "in" if inbound else "out"
        m["src"] = "this server" if m["src"] in local else mask_ip(m["src"])
        m["dst"] = "this server" if m["dst"] in local else mask_ip(m["dst"])
        return m

    def submit(self, features: dict, meta: dict, source: str, channel: str = "live") -> None:
        if len(self.pending) < 5000:
            self.pending.append((features, meta, source, channel))

    # ---- visitor sessions -------------------------------------------------------
    def create_session(self) -> Session | None:
        self.gc_sessions()
        if len(self.sessions) >= MAX_SESSIONS:
            return None
        s = Session()
        self.sessions[s.id] = s
        self.session_by_token[_hash(s.token)] = s.id
        self.channels[s.channel] = Channel(s.channel)
        return s

    def session_for_token(self, token: str) -> Session | None:
        sid = self.session_by_token.get(_hash(token)) if token else None
        return self.sessions.get(sid) if sid else None

    def touch(self, session_id: str) -> Session | None:
        s = self.sessions.get(session_id)
        if s:
            s.last_seen = time.time()
        return s

    def end_session(self, session_id: str) -> None:
        s = self.sessions.pop(session_id, None)
        if not s:
            return
        self.session_by_token.pop(_hash(s.token), None)
        ch = self.channels.pop(s.channel, None)
        if ch:
            ch.publish("ended", {"msg": "Session ended"})
            for q in list(ch.subscribers):
                q.put_nowait(None)

    def gc_sessions(self) -> None:
        now = time.time()
        for sid, s in list(self.sessions.items()):
            active = max(s.last_seen, s.last_push)
            if now - active > SESSION_IDLE_S:
                self.end_session(sid)

    async def _classify_loop(self) -> None:
        while True:
            await asyncio.sleep(0.5)
            det = model_mod.get()
            if not self.pending or det is None:
                continue
            batch, self.pending = self.pending[:1000], self.pending[1000:]
            preds = await asyncio.to_thread(det.predict, [b[0] for b in batch])
            for (feats, meta, source, channel), pred in zip(batch, preds):
                ch = self.channels.get(channel)
                if ch is None:  # session ended while flows were queued
                    continue
                ev = self._event(feats, meta, pred, source)
                ch.record(ev)
                ch.publish("flow", ev)

    def _event(self, feats: dict, meta: dict, pred: dict, source: str, truth: str | None = None) -> dict:
        label = pred["label"]
        ev = {
            "id": next(self.ids),
            "ts": time.time(),
            "source": source,
            **meta,
            "label": label,
            "confidence": pred["confidence"],
            "top": pred["top"],
            "alert": label != "BENIGN" and pred["confidence"] >= settings.alert_confidence,
            "features": {k: round(float(feats.get(k, 0.0)), 3) for k in KEY_FEATURES},
        }
        if truth is not None:
            ev["truth"] = truth
            ev["correct"] = truth == label
        return ev

    async def _stats_loop(self) -> None:
        ticks = 0
        while True:
            await asyncio.sleep(2)
            ticks += 1
            if ticks % 30 == 0:
                self.gc_sessions()
            for name, ch in list(self.channels.items()):
                if name.startswith("s-"):
                    s = self.sessions.get(name[2:])
                    if s and ch.subscribers:
                        s.last_seen = time.time()
                        ch.publish("session", s.info())
                if ch.subscribers:
                    ch.publish("stats", ch.stats())

    # ---- replay ------------------------------------------------------------------
    async def _replay_loop(self) -> None:
        det = model_mod.get()
        path = settings.model_dir / "replay.csv"
        if det is None or not path.exists():
            return

        def prepare() -> tuple[pd.DataFrame, list[dict]]:
            df = pd.read_csv(path)
            return df, det.predict_df(model_mod.clean(df[det.features]))

        df, preds = await asyncio.to_thread(prepare)
        df["_pred"] = preds
        by_label = {k: g for k, g in df.groupby("Label")}
        ch = self.channels["replay"]
        rng = random.Random()
        attacker_net = "203.0.113."
        weights = {"PortScan": 5, "DoS": 5, "BruteForce": 4, "WebAttack": 3, "Bot": 3, "Infiltration": 1}
        plans = {  # flows in burst, flows/sec
            "PortScan": (45, 14.0), "DoS": (35, 7.0), "BruteForce": (28, 4.0),
            "WebAttack": (18, 3.0), "Bot": (12, 2.0), "Infiltration": (4, 1.0),
        }
        benign = by_label.get("BENIGN")
        if benign is None:
            return

        def emit(row: pd.Series, attack: str | None, attacker: str, port_cursor: list[int]) -> None:
            label = row["Label"]
            if label == "BENIGN":
                src = f"198.51.100.{rng.randint(2, 250)}"
                dport = rng.choice([443, 443, 443, 80, 53, 123, 993, 22])
            else:
                src = attacker
                dport = {"PortScan": None, "DoS": 80, "BruteForce": rng.choice([21, 22]),
                         "WebAttack": 80, "Bot": 8080, "Infiltration": 444}.get(label, 80)
                if dport is None:
                    port_cursor[0] += rng.randint(1, 40)
                    dport = port_cursor[0] % 65535 or 1
            feats = row[det.features].to_dict()
            meta = {"src": src, "dst": "192.0.2.10", "sport": rng.randint(32768, 60999),
                    "dport": dport, "proto": "UDP" if dport in (53, 123) else "TCP",
                    "direction": "in",
                    "packets": int(feats["Total Fwd Packets"] + feats["Total Backward Packets"]),
                    "bytes": int(feats["Total Length of Fwd Packets"] + feats["Total Length of Bwd Packets"]),
                    "duration_ms": round(feats["Flow Duration"] / 1000, 1), "end": "replay",
                    "started": time.time()}
            ev = self._event(feats, meta, row["_pred"], "replay", truth=label)
            ch.record(ev)
            ch.publish("flow", ev)

        while True:
            # Quiet stretch: normal traffic only.
            quiet_until = time.monotonic() + rng.uniform(6, 14)
            while time.monotonic() < quiet_until:
                emit(benign.iloc[rng.randrange(len(benign))], None, "", [0])
                await asyncio.sleep(rng.uniform(0.15, 0.6))
            # Attack episode, interleaved with normal traffic.
            fams = [f for f in weights if f in by_label]
            fam = rng.choices(fams, weights=[weights[f] for f in fams])[0]
            count, rate = plans[fam]
            attacker = attacker_net + str(rng.randint(2, 250))
            ch.publish("episode", {"label": fam, "attacker": attacker, "flows": count})
            pool = by_label[fam]
            cursor = [rng.randint(1, 1000)]
            for _ in range(count):
                emit(pool.iloc[rng.randrange(len(pool))], fam, attacker, cursor)
                if rng.random() < 0.25:
                    emit(benign.iloc[rng.randrange(len(benign))], None, "", cursor)
                await asyncio.sleep(rng.uniform(0.5, 1.5) / rate)

    # ---- subscribers -------------------------------------------------------------
    def subscribe(self, channel: str) -> asyncio.Queue:
        ch = self.channels[channel]
        q: asyncio.Queue = asyncio.Queue()
        q.put_nowait(("snapshot", {"recent": list(ch.recent)[-60:], "stats": ch.stats(),
                                   "status": self.status()}))
        ch.subscribers.add(q)
        return q

    def unsubscribe(self, channel: str, q: asyncio.Queue) -> None:
        ch = self.channels.get(channel)
        if ch:
            ch.subscribers.discard(q)


hub = TrafficHub()
