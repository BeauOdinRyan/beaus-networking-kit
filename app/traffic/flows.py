"""A small CICFlowMeter-compatible flow builder, written from scratch.

Packets are grouped into bidirectional flows by 5-tuple. "Forward" is the
direction of the first packet seen. A flow ends on TCP RST, on FIN seen from
both sides, after an idle gap, or when it has lasted too long; then we compute
the CICIDS2017 features listed in features.LIVE_FEATURES. Units follow
CICFlowMeter: times in microseconds, lengths are transport payload bytes,
header length is the TCP/UDP header size.
"""
from __future__ import annotations

import math
import threading
from dataclasses import dataclass, field
from typing import Callable

FIN, SYN, RST, PSH, ACK, URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20
TCP, UDP = 6, 17


@dataclass(slots=True)
class Packet:
    ts: float          # seconds (float, epoch)
    src: str
    dst: str
    sport: int
    dport: int
    proto: int         # 6 tcp, 17 udp
    payload: int       # transport payload bytes
    header: int        # transport header bytes
    flags: int = 0     # TCP flags
    window: int = -1   # TCP window (raw), -1 for UDP


def _stats(xs: list[float]) -> tuple[float, float, float, float]:
    """max, min, mean, sample std (ddof=1, like Apache Commons in CICFlowMeter)."""
    n = len(xs)
    if n == 0:
        return 0.0, 0.0, 0.0, 0.0
    mean = sum(xs) / n
    std = math.sqrt(sum((x - mean) ** 2 for x in xs) / (n - 1)) if n > 1 else 0.0
    return float(max(xs)), float(min(xs)), mean, std


def _iats(ts: list[float]) -> list[float]:
    return [(b - a) * 1e6 for a, b in zip(ts, ts[1:])]


@dataclass
class Flow:
    src: str
    dst: str
    sport: int
    dport: int
    proto: int
    first: float
    last: float
    fwd_len: list[int] = field(default_factory=list)
    bwd_len: list[int] = field(default_factory=list)
    fwd_ts: list[float] = field(default_factory=list)
    bwd_ts: list[float] = field(default_factory=list)
    all_ts: list[float] = field(default_factory=list)
    fwd_hdr: list[int] = field(default_factory=list)
    bwd_hdr: list[int] = field(default_factory=list)
    flags_seen: int = 0
    fin_fwd: bool = False
    fin_bwd: bool = False
    init_win_fwd: int = -1
    init_win_bwd: int = -1
    closed_reason: str = ""

    def add(self, p: Packet, forward: bool) -> None:
        self.last = p.ts
        self.all_ts.append(p.ts)
        self.flags_seen |= p.flags
        if forward:
            self.fwd_len.append(p.payload)
            self.fwd_ts.append(p.ts)
            self.fwd_hdr.append(p.header)
            if self.init_win_fwd == -1 and p.proto == TCP:
                self.init_win_fwd = p.window
            if p.flags & FIN:
                self.fin_fwd = True
        else:
            self.bwd_len.append(p.payload)
            self.bwd_ts.append(p.ts)
            self.bwd_hdr.append(p.header)
            if self.init_win_bwd == -1 and p.proto == TCP:
                self.init_win_bwd = p.window
            if p.flags & FIN:
                self.fin_bwd = True

    @property
    def packets(self) -> int:
        return len(self.all_ts)

    def features(self) -> dict[str, float]:
        dur_us = max(0.0, (self.last - self.first) * 1e6)
        dur_s = dur_us / 1e6
        nf, nb = len(self.fwd_len), len(self.bwd_len)
        fsum, bsum = float(sum(self.fwd_len)), float(sum(self.bwd_len))
        fmax, fmin, fmean, fstd = _stats(self.fwd_len)
        bmax, bmin, bmean, bstd = _stats(self.bwd_len)
        flow_iat = _iats(self.all_ts)
        fwd_iat = _iats(self.fwd_ts)
        bwd_iat = _iats(self.bwd_ts)
        fimax, fimin, fimean, fistd = _stats(flow_iat)
        wmax, wmin, wmean, wstd = _stats(fwd_iat)
        vmax, vmin, vmean, vstd = _stats(bwd_iat)
        rate = (lambda x: x / dur_s) if dur_s > 0 else (lambda x: 0.0)
        return {
            "Flow Duration": dur_us,
            "Total Fwd Packets": nf,
            "Total Backward Packets": nb,
            "Total Length of Fwd Packets": fsum,
            "Total Length of Bwd Packets": bsum,
            "Fwd Packet Length Max": fmax,
            "Fwd Packet Length Min": fmin,
            "Fwd Packet Length Mean": fmean,
            "Fwd Packet Length Std": fstd,
            "Bwd Packet Length Max": bmax,
            "Bwd Packet Length Min": bmin,
            "Bwd Packet Length Mean": bmean,
            "Bwd Packet Length Std": bstd,
            "Flow Bytes/s": rate(fsum + bsum),
            "Flow Packets/s": rate(nf + nb),
            "Flow IAT Mean": fimean,
            "Flow IAT Std": fistd,
            "Flow IAT Max": fimax,
            "Flow IAT Min": fimin,
            "Fwd IAT Total": float(sum(fwd_iat)),
            "Fwd IAT Mean": wmean,
            "Fwd IAT Std": wstd,
            "Fwd IAT Max": wmax,
            "Fwd IAT Min": wmin,
            "Bwd IAT Total": float(sum(bwd_iat)),
            "Bwd IAT Mean": vmean,
            "Bwd IAT Std": vstd,
            "Bwd IAT Max": vmax,
            "Bwd IAT Min": vmin,
            "Fwd Header Length": float(sum(self.fwd_hdr)),
            "Bwd Header Length": float(sum(self.bwd_hdr)),
            "Fwd Packets/s": rate(nf),
            "Bwd Packets/s": rate(nb),
            "Down/Up Ratio": float(nb // nf) if nf else 0.0,
            "Init_Win_bytes_forward": float(self.init_win_fwd),
            "Init_Win_bytes_backward": float(self.init_win_bwd),
            "act_data_pkt_fwd": float(sum(1 for x in self.fwd_len if x > 0)),
            "min_seg_size_forward": float(min(self.fwd_hdr)) if self.fwd_hdr else 0.0,
        }

    def meta(self) -> dict:
        return {"src": self.src, "dst": self.dst, "sport": self.sport, "dport": self.dport,
                "proto": "TCP" if self.proto == TCP else "UDP", "packets": self.packets,
                "bytes": int(sum(self.fwd_len) + sum(self.bwd_len)),
                "duration_ms": round((self.last - self.first) * 1000, 1),
                "end": self.closed_reason, "started": self.first}


Key = tuple


class FlowTracker:
    """Thread-safe. Call process() per packet and expire() about once a second."""

    def __init__(self, on_flow: Callable[[Flow], None], idle_timeout: float = 10.0,
                 active_timeout: float = 120.0, max_flows: int = 50_000) -> None:
        self.on_flow = on_flow
        self.idle = idle_timeout
        self.active = active_timeout
        self.max_flows = max_flows
        self.flows: dict[Key, Flow] = {}
        self.lock = threading.Lock()
        self.dropped = 0

    @staticmethod
    def key(p: Packet) -> Key:
        a, b = (p.src, p.sport), (p.dst, p.dport)
        return (min(a, b), max(a, b), p.proto)

    def process(self, p: Packet) -> None:
        finished: list[Flow] = []
        with self.lock:
            k = self.key(p)
            flow = self.flows.get(k)
            if flow is not None and (p.ts - flow.last > self.idle or p.ts - flow.first > self.active):
                flow.closed_reason = "timeout"
                finished.append(self.flows.pop(k))
                flow = None
            if flow is None:
                if len(self.flows) >= self.max_flows:
                    self.dropped += 1
                    return
                flow = Flow(p.src, p.dst, p.sport, p.dport, p.proto, p.ts, p.ts)
                self.flows[k] = flow
            forward = (p.src, p.sport) == (flow.src, flow.sport)
            flow.add(p, forward)
            if p.proto == TCP:
                if p.flags & RST:
                    flow.closed_reason = "rst"
                    finished.append(self.flows.pop(k))
                elif flow.fin_fwd and flow.fin_bwd:
                    flow.closed_reason = "fin"
                    finished.append(self.flows.pop(k))
        for f in finished:
            self.on_flow(f)

    def expire(self, now: float) -> None:
        finished: list[Flow] = []
        with self.lock:
            for k, f in list(self.flows.items()):
                if now - f.last > self.idle or now - f.first > self.active:
                    f.closed_reason = "timeout"
                    finished.append(self.flows.pop(k))
        for f in finished:
            self.on_flow(f)

    def flush(self) -> None:
        self.expire(float("inf"))
