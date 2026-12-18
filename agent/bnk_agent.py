"""Beau's Networking Kit agent: capture flows on YOUR computer and watch them
classified live on the site.

    pip install scapy httpx
    # Windows: install Npcap (https://npcap.com) and use an Administrator terminal.
    # macOS / Linux: run with sudo.
    python agent/bnk_agent.py --server https://your-site.example --token bnk_xxx

Get a token from the site: Live traffic -> "My computer" -> Create connection
code. It only works for your private session and expires after two hours of
inactivity. The site owner can instead use the server's INGEST_TOKEN to feed
the public "live" channel.

Only flow statistics (addresses, ports, sizes, timings) are sent, never packet
contents. Only run this on networks you own or are allowed to monitor.
"""
from __future__ import annotations

import argparse
import ctypes
import os
import socket
import sys
import threading
import time
from pathlib import Path

try:
    import httpx
except ImportError:
    sys.exit("Missing dependency: run  pip install scapy httpx")

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.traffic.capture import parse  # noqa: E402
from app.traffic.flows import Flow, FlowTracker  # noqa: E402


def is_admin() -> bool:
    try:
        return os.geteuid() == 0  # type: ignore[attr-defined]
    except AttributeError:
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        except Exception:
            return False


def list_interfaces() -> None:
    from scapy.all import conf, get_if_list

    if sys.platform == "win32":
        print(conf.ifaces)
        print('\nUse the "Name" column, e.g.  --iface "Wi-Fi"')
    else:
        print("\n".join(get_if_list()))
    print(f"\nDefault (used when --iface is left out): {conf.iface}")


def server_ips(url: str) -> set[str]:
    host = httpx.URL(url).host
    try:
        return {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except OSError:
        return set()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--server", help="Base URL of the site, e.g. https://bnk.example.com")
    ap.add_argument("--token", default=None, help="Connection code from the site (or set BNK_TOKEN)")
    ap.add_argument("--iface", default=None, help="Interface to capture on (default: the one with internet access)")
    ap.add_argument("--filter", default="(ip or ip6) and (tcp or udp) and not port 53")
    ap.add_argument("--name", default=socket.gethostname()[:40], help="Name shown on the site")
    ap.add_argument("--list", action="store_true", help="List network interfaces and exit")
    args = ap.parse_args()

    try:
        import scapy  # noqa: F401
    except ImportError:
        sys.exit("Missing dependency: run  pip install scapy httpx")
    if args.list:
        list_interfaces()
        return
    if not args.server:
        ap.error("--server is required")
    token = args.token or os.environ.get("BNK_TOKEN") or os.environ.get("BNK_INGEST_TOKEN", "")
    if not token:
        sys.exit("No token. Create a connection code on the site and pass it with --token.")
    if not is_admin():
        hint = 'Open the terminal with "Run as administrator".' if sys.platform == "win32" else "Run it with sudo."
        print(f"Warning: packet capture usually needs admin rights. {hint}")

    base = args.server.rstrip("/")
    client = httpx.Client(timeout=10, headers={"Authorization": f"Bearer {token}"})
    try:
        hello = client.post(f"{base}/api/traffic/ingest", json={"agent": args.name, "flows": []})
    except httpx.HTTPError as exc:
        sys.exit(f"Cannot reach {base}: {exc}")
    if hello.status_code == 401:
        sys.exit("The site rejected the token: it may have expired. Create a new connection code.")
    if hello.status_code >= 400:
        sys.exit(f"The site answered {hello.status_code}: {hello.text[:200]}")

    from scapy.all import AsyncSniffer

    skip = server_ips(base)  # don't report our own uploads as traffic
    pending: list[dict] = []
    lock = threading.Lock()

    def on_flow(f: Flow) -> None:
        m = f.meta()
        if m["src"] in skip or m["dst"] in skip:
            return
        with lock:
            pending.append({"features": f.features(), "src": m["src"], "dst": m["dst"],
                            "sport": m["sport"], "dport": m["dport"], "proto": m["proto"],
                            "packets": m["packets"], "bytes": m["bytes"], "duration_ms": m["duration_ms"]})

    tracker = FlowTracker(on_flow, idle_timeout=10, active_timeout=120)

    def handle(pkt):
        p = parse(pkt)
        if p is not None:
            tracker.process(p)

    sniffer = AsyncSniffer(iface=args.iface, filter=args.filter, prn=handle, store=False)
    try:
        sniffer.start()
        time.sleep(0.8)
    except Exception as exc:
        sys.exit(f"Could not start capture: {exc}")
    if not getattr(sniffer, "running", False):
        exc = getattr(sniffer, "exception", None)
        tip = "Is Npcap installed and is this terminal running as Administrator?" if sys.platform == "win32" \
            else "Did you run it with sudo?"
        sys.exit(f"Capture did not start ({exc or 'permission denied'}). {tip}")

    print(f"Connected. Capturing on {args.iface or 'the default interface'} and sending flows to {base}.")
    print("Browse as normal; flows appear on the site when a connection finishes or goes idle (~10 s). Ctrl+C to stop.")
    sent, last_beat = 0, time.time()
    try:
        while True:
            time.sleep(2)
            tracker.expire(time.time())
            with lock:
                batch, pending[:] = pending[:500], pending[500:]
            if not batch and time.time() - last_beat < 10:
                continue
            try:
                r = client.post(f"{base}/api/traffic/ingest", json={"agent": args.name, "flows": batch})
                if r.status_code == 401:
                    print("\nThe session has ended on the site. Create a new code to continue.")
                    break
                r.raise_for_status()
                sent += len(batch)
                last_beat = time.time()
                print(f"\rsent {sent} flows", end="", flush=True)
            except httpx.HTTPError as exc:
                print(f"\nupload failed (will retry): {exc}")
    except KeyboardInterrupt:
        pass
    finally:
        try:
            sniffer.stop()
        except Exception:
            pass
        print("\nStopped.")


if __name__ == "__main__":
    main()
