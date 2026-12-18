"""Live packet capture on the server's own network interface.

This is what makes the traffic module genuinely live once the site is online:
the server sniffs the packets reaching it from the internet (visitors, crawlers
and the constant background of scanners and SSH brute-forcers every public IP
receives), builds flows with our FlowTracker and hands them to the hub.

Needs root or CAP_NET_RAW, and host networking in Docker (see DEPLOY.md).
Payloads are never stored or shown: only sizes, timings and ports.
"""
from __future__ import annotations

import logging
import threading
import time
from typing import Callable

from .flows import Flow, FlowTracker, Packet

log = logging.getLogger("bnk.capture")


class Capture:
    def __init__(self, iface: str, bpf: str, on_flow: Callable[[Flow], None],
                 idle_timeout: float, active_timeout: float) -> None:
        self.iface = iface
        self.bpf = bpf
        self.tracker = FlowTracker(on_flow, idle_timeout, active_timeout)
        self.local_ips: set[str] = set()
        self.packets = 0
        self.errors = 0
        self.started_at = 0.0
        self._sniffer = None
        self._stop = threading.Event()

    def start(self) -> None:
        from scapy.all import AsyncSniffer, get_if_addr  # imported lazily: heavy

        try:
            ip = get_if_addr(self.iface)
            if ip and ip != "0.0.0.0":
                self.local_ips.add(ip)
        except Exception:
            pass
        try:
            from scapy.arch import get_if_addr6

            ip6 = get_if_addr6(self.iface)
            if ip6:
                self.local_ips.add(ip6)
        except Exception:
            pass

        self._sniffer = AsyncSniffer(iface=self.iface, filter=self.bpf or None,
                                     prn=self._handle, store=False)
        self._sniffer.start()
        time.sleep(0.5)
        # AsyncSniffer swallows start-up errors into its thread; surface them.
        if not getattr(self._sniffer, "running", False):
            exc = getattr(self._sniffer, "exception", None)
            raise RuntimeError(f"sniffer did not start: {exc or 'permission denied?'}")
        self.started_at = time.time()
        threading.Thread(target=self._expiry_loop, name="flow-expiry", daemon=True).start()
        log.info("capturing on %s (%s), local ips %s", self.iface, self.bpf, self.local_ips)

    def stop(self) -> None:
        self._stop.set()
        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception:
                pass
        self.tracker.flush()

    def _expiry_loop(self) -> None:
        while not self._stop.wait(1.0):
            self.tracker.expire(time.time())

    def _handle(self, pkt) -> None:
        try:
            p = parse(pkt)
        except Exception:
            self.errors += 1
            return
        if p is not None:
            self.packets += 1
            self.tracker.process(p)


def parse(pkt) -> Packet | None:
    from scapy.layers.inet import IP, TCP, UDP
    from scapy.layers.inet6 import IPv6

    if IP in pkt:
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
        l4_len = int(ip.len) - int(ip.ihl) * 4
    elif IPv6 in pkt:
        ip = pkt[IPv6]
        src, dst = ip.src, ip.dst
        l4_len = int(ip.plen)
    else:
        return None
    ts = float(pkt.time)
    if TCP in pkt:
        t = pkt[TCP]
        hdr = int(t.dataofs or 5) * 4
        return Packet(ts, src, dst, int(t.sport), int(t.dport), 6, max(0, l4_len - hdr), hdr,
                      int(t.flags), int(t.window))
    if UDP in pkt:
        u = pkt[UDP]
        return Packet(ts, src, dst, int(u.sport), int(u.dport), 17,
                      max(0, int(u.len or 8) - 8), 8, 0, -1)
    return None
