"""Find Google Play apps that impersonate a brand.

Google Play has no public search API; this uses the google-play-scraper
library, so it can break if Google changes its pages. Results are cached and
rate-limited to stay gentle. A high score means "a human should look at this",
not "this is malware": plenty of third-party apps legitimately mention brands.
"""
from __future__ import annotations

import asyncio
import io
import time
from typing import Callable
from urllib.parse import urlparse

import httpx

from . import brands

Emit = Callable[[str, dict], None]
ICON_HOST = "play-lh.googleusercontent.com"
BAIT_WORDS = ("login", "log in", "verify", "verification", "secure", "security", "support", "unlock",
              "recovery", "refund", "update", "wallet connect", "helpdesk", "customer care")
FREEMAIL = ("gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "proton.me", "protonmail.com",
            "yandex.ru", "mail.ru", "aol.com", "icloud.com", "gmx.com")
_cache: dict[tuple[str, str], tuple[float, dict]] = {}
CACHE_S = 3600


def _installs(text: str | None) -> int:
    try:
        return int((text or "0").replace(",", "").replace("+", ""))
    except ValueError:
        return 0


async def _icon_hash(client: httpx.AsyncClient, url: str | None) -> int | None:
    """64-bit difference hash of an app icon (only fetched from Google's icon CDN)."""
    if not url:
        return None
    p = urlparse(url)
    if p.scheme != "https" or p.hostname != ICON_HOST:
        return None
    try:
        r = await client.get(url + ("=w64" if "=" not in url.rsplit("/", 1)[-1] else ""))
        if r.status_code != 200 or len(r.content) > 2_000_000:
            return None
        from PIL import Image

        img = Image.open(io.BytesIO(r.content)).convert("L").resize((9, 8), Image.LANCZOS)
        px = list(img.getdata())
        bits = 0
        for row in range(8):
            for col in range(8):
                bits = (bits << 1) | (px[row * 9 + col] > px[row * 9 + col + 1])
        return bits
    except Exception:
        return None


def icon_similarity(a: int | None, b: int | None) -> int | None:
    if a is None or b is None:
        return None
    return round(100 * (1 - bin(a ^ b).count("1") / 64))


def score_app(app: dict, brand: str, official_devs: set[str], official_pkgs: set[str]) -> tuple[int, str, list[str]]:
    reasons: list[str] = []
    if app["appId"] in official_pkgs or app.get("developer") in official_devs:
        return 0, "official", [f"Published by {brand}'s official developer account"]
    s = 0
    claimed = brands.find_brand(app.get("title", ""), app["appId"].replace(".", " "))
    mentions = brand.lower() in (app.get("title") or "").lower() or (claimed and claimed[0] == brand)
    if not mentions:
        # Try a direct fuzzy match on the brand typed by the user (unknown brands).
        sk_b, sk_t = brands.skeleton(brand), brands.skeleton(app.get("title", ""))
        mentions = bool(sk_b) and sk_b in sk_t
    if mentions:
        s += 35
        reasons.append(f"Uses the {brand} name but is published by “{app.get('developer') or 'unknown'}”")
    exact = mentions and brands.skeleton(app.get("title", "")) == brands.skeleton(brand)
    if exact:
        s += 20
        reasons.append("Title is the brand name and nothing else")
    sim = app.get("icon_similarity")
    installs = _installs(app.get("installs"))
    if not mentions and installs >= 100_000:
        sim = None  # an established app with a similar colour scheme is not a copycat
    if sim is not None and sim >= 85:
        s += 30
        reasons.append(f"Icon is {sim}% similar to the official app icon")
    elif sim is not None and sim >= 70:
        s += 15
        reasons.append(f"Icon resembles the official one ({sim}%)")
    title = (app.get("title") or "").lower()
    bait = [w for w in BAIT_WORDS if w in title]
    if bait and mentions:
        s += 10
        reasons.append(f"Title uses credential-bait wording (“{bait[0]}”)")
    if mentions and installs and installs < 10_000:
        s += 10
        reasons.append(f"Few installs ({app.get('installs')})")
    email = (app.get("developerEmail") or "").lower()
    if mentions and email.split("@")[-1] in FREEMAIL:
        s += 10
        reasons.append("Developer contact is a free webmail address")
    released = app.get("released_ts")
    if mentions and released and time.time() - released < 120 * 86400:
        s += 8
        reasons.append("Published in the last four months")
    if not reasons:
        reasons.append("Matched the search but shows no impersonation signs")
    copies_look = (sim is not None and sim >= 70) or bool(bait) or exact
    if mentions and not copies_look and s > 40:
        s = 40
        reasons.append("Doesn't copy the brand's icon or use login wording: more likely a third-party guide or tool")
    s = min(100, s)
    level = "critical" if s >= 70 else "high" if s >= 45 else "medium" if s >= 25 else "low"
    return s, level, reasons


async def search_lookalikes(query: str, country: str, emit: Emit) -> dict:
    import google_play_scraper as gps

    key = (query.lower(), country)
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < CACHE_S:
        emit("log", {"msg": "Using results cached in the last hour", "level": "info"})
        return hit[1]

    known = next((b for b in brands.BRANDS if b.lower() == query.lower()), None)
    brand = known or query.strip()
    official_pkgs = set(brands.BRANDS.get(brand, {}).get("packages", []))
    queries = [brand, f"{brand} login", f"{brand} app", f"{brand} wallet", f"{brand} support"]
    emit("start", {"brand": brand, "known": bool(known), "queries": queries})

    found: dict[str, dict] = {}
    for i, q in enumerate(queries):
        try:
            results = await asyncio.to_thread(gps.search, q, n_hits=30, lang="en", country=country)
        except Exception as exc:
            emit("log", {"msg": f"Search “{q}” failed: {type(exc).__name__}", "level": "warn"})
            results = []
        new = 0
        for r in results or []:
            if r.get("appId") and r["appId"] not in found:
                found[r["appId"]] = {k: r.get(k) for k in ("appId", "title", "developer", "icon", "installs")}
                found[r["appId"]]["rating"] = r.get("score")
                new += 1
        emit("progress", {"phase": "search", "done": i + 1, "total": len(queries), "found": len(found)})
        emit("log", {"msg": f"“{q}”: {len(results or [])} results, {new} new", "level": "info"})
        await asyncio.sleep(0.4)
    if not found:
        raise RuntimeError("Google Play returned no results (the store may be blocking requests).")

    # Who is the real publisher?
    official_devs: set[str] = set()
    for a in found.values():
        if a["appId"] in official_pkgs and a.get("developer"):
            official_devs.add(a["developer"])
    if not official_devs:
        top = max((a for a in found.values() if brand.lower() in (a.get("title") or "").lower()),
                  key=lambda a: _installs(a.get("installs")), default=None)
        if top:
            official_devs.add(top["developer"])
            official_pkgs.add(top["appId"])
            emit("log", {"msg": f"Assuming the official publisher is “{top['developer']}” "
                                f"(most-installed app named {brand})", "level": "warn"})
    else:
        emit("log", {"msg": f"Official publisher: {', '.join(sorted(official_devs))}", "level": "ok"})

    official_icon_url = next((a["icon"] for a in found.values() if a["appId"] in official_pkgs), None)
    async with httpx.AsyncClient(timeout=8, follow_redirects=False) as client:
        official_hash = await _icon_hash(client, official_icon_url)
        sem = asyncio.Semaphore(8)
        done = 0

        async def compare(a: dict) -> None:
            nonlocal done
            async with sem:
                a["icon_similarity"] = icon_similarity(official_hash, await _icon_hash(client, a.get("icon")))
            done += 1
            emit("progress", {"phase": "icons", "done": done, "total": len(found), "found": len(found)})

        await asyncio.gather(*(compare(a) for a in found.values()))

    # Details (developer e-mail, release date) for the apps that look most like impersonators.
    prelim = []
    for a in found.values():
        a["score"], a["level"], a["reasons"] = score_app(a, brand, official_devs, official_pkgs)
        prelim.append(a)
    suspects = sorted((a for a in prelim if a["level"] != "official"), key=lambda a: -a["score"])[:12]
    for i, a in enumerate(suspects):
        try:
            d = await asyncio.to_thread(gps.app, a["appId"], lang="en", country=country)
            a["developerEmail"] = d.get("developerEmail")
            a["developerWebsite"] = d.get("developerWebsite")
            a["genre"] = d.get("genre")
            a["ratings"] = d.get("ratings")
            a["released"] = d.get("released")
            a["url"] = d.get("url")
            if d.get("released"):  # e.g. "Mar 4, 2025"
                try:
                    a["released_ts"] = time.mktime(time.strptime(d["released"], "%b %d, %Y"))
                except ValueError:
                    pass
        except Exception:
            pass
        a["score"], a["level"], a["reasons"] = score_app(a, brand, official_devs, official_pkgs)
        emit("candidate", a)
        emit("progress", {"phase": "details", "done": i + 1, "total": len(suspects), "found": len(found)})
        await asyncio.sleep(0.3)

    apps = sorted(prelim, key=lambda a: (a["level"] != "official", -a["score"]))
    result = {"brand": brand, "country": country, "known_brand": bool(known),
              "official_developers": sorted(official_devs), "official_packages": sorted(official_pkgs),
              "apps": [a for a in apps if a["level"] == "official" or a["score"] > 0][:60],
              "searched": len(found)}
    _cache[key] = (time.time(), result)
    return result
