"""The scan pipeline.

dnstwist generates the permutations. Everything after that is ours, so we can
stream progress: async DNS resolution in parallel, then a safe page fetch and
comparison against the real site, then scoring.

Events emitted (type, data):
  start     {domain, total, fuzzers}
  progress  {checked, total, registered, phase}
  hit       finding (DNS facts + preliminary score)
  finding   finding (with web analysis + final score)
  log       {msg, level}
  done      {checked, total, registered, duration}
"""
from __future__ import annotations

import asyncio
import time
from collections import Counter
from typing import Callable

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx

from ..config import settings
from . import netsafe
from .scoring import score_finding

Emit = Callable[[str, dict], None]

FUZZER_PRIORITY = [
    "homoglyph", "cyrillic", "omission", "repetition", "transposition", "insertion",
    "replacement", "vowel-swap", "hyphenation", "addition", "plural", "bitsquatting",
    "subdomain", "dictionary", "tld-swap", "various",
]


def generate_permutations(domain: str, limit: int) -> list[dict]:
    import dnstwist

    fz = dnstwist.Fuzzer(domain)
    fz.generate()
    perms = [{"fuzzer": p["fuzzer"], "domain": p["domain"]} for p in fz.domains
             if p["fuzzer"] != "*original" and p["domain"] != domain]
    rank = {f: i for i, f in enumerate(FUZZER_PRIORITY)}
    perms.sort(key=lambda p: (rank.get(p["fuzzer"], 99), p["domain"]))
    return perms[:limit]


def make_resolver() -> dns.asyncresolver.Resolver:
    if settings.dns_servers == ["system"]:
        r = dns.asyncresolver.Resolver()  # hosts that block outbound DNS (e.g. some PaaS)
    else:
        r = dns.asyncresolver.Resolver(configure=False)
        r.nameservers = settings.dns_servers
    r.timeout = 2.0
    r.lifetime = 4.0
    return r


async def _records(r: dns.asyncresolver.Resolver, name: str, rtype: str) -> list[str]:
    try:
        ans = await r.resolve(name, rtype, raise_on_no_answer=False)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers, dns.exception.Timeout,
            dns.resolver.NoAnswer):
        return []
    if ans.rrset is None:
        return []
    out = []
    for rr in ans.rrset:
        if rtype == "MX":
            out.append(str(rr.exchange).rstrip("."))
        elif rtype == "NS":
            out.append(str(rr.target).rstrip("."))
        else:
            out.append(rr.to_text())
    return sorted(set(out))[:6]


async def lookup(r: dns.asyncresolver.Resolver, name: str) -> dict | None:
    """Return DNS facts if the name exists, None if NXDOMAIN, raise on timeout."""
    try:
        ans = await r.resolve(name, "A", raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return None
    except dns.resolver.NoNameservers:
        return None
    a = sorted({rr.to_text() for rr in ans.rrset}) if ans.rrset is not None else []
    aaaa, mx, ns = await asyncio.gather(
        _records(r, name, "AAAA"), _records(r, name, "MX"), _records(r, name, "NS"))
    if not (a or aaaa or mx or ns):
        # NOERROR with no data at all (e.g. a parent-zone artefact): treat as unregistered.
        return None
    return {"a": a[:6], "aaaa": aaaa, "mx": mx, "ns": ns}


async def resolve_ips(r: dns.asyncresolver.Resolver, name: str) -> list[str]:
    a, aaaa = await asyncio.gather(_records(r, name, "A"), _records(r, name, "AAAA"))
    return a + aaaa


async def run_scan(domain: str, emit: Emit, limit: int | None = None) -> dict:
    started = time.monotonic()
    limit = limit or settings.max_permutations
    emit("log", {"msg": f"Generating permutations of {domain} with dnstwist", "level": "info"})
    perms = await asyncio.to_thread(generate_permutations, domain, limit)
    total = len(perms)
    emit("start", {"domain": domain, "total": total,
                   "fuzzers": dict(Counter(p["fuzzer"] for p in perms).most_common())})
    emit("log", {"msg": f"{total} candidate domains. Resolving via {', '.join(settings.dns_servers)}",
                 "level": "info"})

    r = make_resolver()
    sem = asyncio.Semaphore(settings.dns_concurrency)
    checked = 0
    registered: list[dict] = []
    timeouts = 0
    last_progress = 0.0

    def progress(force: bool = False, phase: str = "dns") -> None:
        nonlocal last_progress
        now = time.monotonic()
        if force or now - last_progress > 0.2:
            last_progress = now
            emit("progress", {"checked": checked, "total": total,
                              "registered": len(registered), "phase": phase})

    retry: list[dict] = []

    async def check(p: dict, gate: asyncio.Semaphore = sem, final: bool = False) -> None:
        nonlocal checked, timeouts
        async with gate:
            try:
                facts = await lookup(r, p["domain"])
            except Exception:
                if not final:
                    retry.append(p)  # small hosts drop bursts of queries: try again, gently
                    return
                facts = None
                timeouts += 1
        checked += 1
        if facts:
            f = {"domain": p["domain"], "display": netsafe.display_name(p["domain"]),
                 "fuzzer": p["fuzzer"], **facts, "web": None}
            f["score"], f["level"], f["reasons"] = score_finding(f, domain)
            registered.append(f)
            emit("hit", f)
        progress()

    original_task = asyncio.create_task(resolve_ips(r, domain))
    await asyncio.gather(*(check(p) for p in perms))
    if retry:
        emit("log", {"msg": f"Retrying {len(retry)} slow lookups at a gentler pace", "level": "info"})
        gentle = asyncio.Semaphore(max(4, settings.dns_concurrency // 8))
        await asyncio.gather(*(check(p, gentle, final=True) for p in retry))
    progress(force=True)
    if timeouts:
        emit("log", {"msg": f"{timeouts} lookups timed out and were skipped", "level": "warn"})
    emit("log", {"msg": f"DNS phase done: {len(registered)} registered look-alikes", "level": "ok"})

    # ---- web analysis ----------------------------------------------------
    original_ips = await original_task
    web_candidates = []
    for f in registered:
        addrs = f["a"] + f["aaaa"]
        if any(netsafe.is_public_ip(ip) for ip in addrs):
            web_candidates.append(f)
        elif addrs:
            # e.g. a look-alike pointing at 127.0.0.1 or 10.x: never fetched (SSRF guard).
            f["web"] = {"ok": False, "skipped": True, "status": None,
                        "error": "points to a private/reserved IP, not fetched"}
            emit("finding", f)
    emit("progress", {"checked": 0, "total": len(web_candidates), "registered": len(registered),
                      "phase": "web"})
    if web_candidates:
        emit("log", {"msg": f"Fetching the real site and {len(web_candidates)} look-alike pages "
                            "(pinned public IPs only)", "level": "info"})
    timeout = httpx.Timeout(6.0, connect=4.0)
    async with httpx.AsyncClient(verify=False, timeout=timeout, follow_redirects=False,
                                 limits=httpx.Limits(max_connections=20)) as client:
        resolver_fn = lambda name: resolve_ips(r, name)  # noqa: E731
        original_html = ""
        if original_ips and web_candidates:
            original_page = await netsafe.fetch_page(client, domain, original_ips, resolver_fn)
            if original_page.get("ok"):
                original_html = original_page.get("html", "")
                emit("log", {"msg": f"Loaded the real site ({len(original_html) // 1024} KB) as reference",
                             "level": "info"})
            else:
                emit("log", {"msg": f"The real site refused us (HTTP {original_page.get('status') or original_page.get('error')}); "
                                    "scoring will rely on brand mentions instead of page similarity",
                             "level": "warn"})
        web_sem = asyncio.Semaphore(10)
        done_web = 0

        async def analyse(f: dict) -> None:
            nonlocal done_web
            async with web_sem:
                try:
                    page = await asyncio.wait_for(
                        netsafe.fetch_page(client, f["domain"], f["a"] + f["aaaa"], resolver_fn), 20)
                except asyncio.TimeoutError:
                    page = {"ok": False, "error": "timeout", "html": "", "redirects": [],
                            "final_host": f["domain"], "status": None}
            doc = page.get("html", "")
            final = page.get("final_host") or f["domain"]
            f["web"] = {
                "ok": page.get("ok", False),
                "status": page.get("status"),
                "error": page.get("error"),
                "scheme": page.get("scheme"),
                "title": netsafe.page_title(doc),
                "login_form": netsafe.has_login_form(doc),
                "parked": netsafe.looks_parked(doc),
                "similarity": netsafe.similarity(doc, original_html) if page.get("ok") else 0,
                "brand_mention": bool(page.get("ok")) and netsafe.mentions_brand(doc, domain),
                "redirects": page.get("redirects", []),
                "final_host": final,
                "redirects_to_original": final == domain or final.endswith("." + domain),
            }
            f["score"], f["level"], f["reasons"] = score_finding(f, domain)
            done_web += 1
            emit("finding", f)
            emit("progress", {"checked": done_web, "total": len(web_candidates),
                              "registered": len(registered), "phase": "web"})

        await asyncio.gather(*(analyse(f) for f in web_candidates))

    duration = round(time.monotonic() - started, 1)
    registered.sort(key=lambda f: f["score"], reverse=True)
    summary = {"checked": checked, "total": total, "registered": len(registered),
               "duration": duration,
               "levels": dict(Counter(f["level"] for f in registered))}
    emit("log", {"msg": f"Scan complete in {duration}s", "level": "ok"})
    return {"summary": summary, "findings": registered}
