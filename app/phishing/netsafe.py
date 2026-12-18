"""Fetching attacker-controlled web pages without opening an SSRF hole.

A look-alike domain is chosen by whoever registered it, so its DNS can point
at 127.0.0.1, 10.x, or a cloud metadata address. We therefore:
  * resolve the name ourselves and only connect to globally routable IPs,
  * connect to that pinned IP (Host header + TLS SNI carry the name), so a
    second DNS lookup cannot be rebound to an internal address,
  * re-check every redirect hop the same way, cap hops, bytes and time.
"""
from __future__ import annotations

import html
import ipaddress
import re
from typing import Awaitable, Callable
from urllib.parse import urljoin, urlparse

import httpx

# A normal browser UA: phishing kits "cloak" (show a harmless page) to anything
# that looks like a security crawler, and big brands block bot UAs outright.
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
MAX_HOPS = 4

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z0-9-]{2,63}$")


def is_public_ip(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.is_global and not addr.is_multicast


def _is_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except ValueError:
        return False


def normalise_domain(raw: str) -> str:
    """Turn user input ('https://www.Example.com/login') into 'example.com'.

    Raises ValueError with a human message when the input is not a domain.
    """
    s = (raw or "").strip().lower()
    if not s:
        raise ValueError("Enter a domain, e.g. example.com")
    if "://" in s:
        s = urlparse(s).hostname or ""
    s = s.split("/")[0].split("?")[0].split("#")[0].split("@")[-1]
    s = s.split(":")[0].strip(".")
    if s.startswith("www."):
        s = s[4:]
    if _is_ip(s):
        raise ValueError("That is an IP address. Enter a domain name instead.")
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("That domain contains characters that are not valid in a hostname.")
    if not DOMAIN_RE.match(s):
        raise ValueError("That does not look like a valid domain name.")
    return s


def display_name(domain: str) -> str:
    """Punycode → Unicode for display (xn--pple-43d.com → аpple.com)."""
    try:
        return domain.encode("ascii").decode("idna")
    except UnicodeError:
        return domain


ResolveFn = Callable[[str], Awaitable[list[str]]]


async def fetch_page(client: httpx.AsyncClient, host: str, ips: list[str], resolve: ResolveFn,
                     max_bytes: int = 300_000) -> dict:
    """GET http(s)://host/ via a pinned public IP, following safe redirects."""
    result: dict = {"ok": False, "status": None, "html": "", "final_host": host,
                    "redirects": [], "scheme": None, "error": None}
    path = "/"
    schemes = ["https", "http"]
    for hop in range(MAX_HOPS):
        safe = [ip for ip in ips if is_public_ip(ip)]
        safe.sort(key=lambda ip: ":" in ip)  # prefer IPv4
        if not safe:
            result["error"] = "no public IP address" if ips else "no address"
            return result
        ip = safe[0]
        literal = f"[{ip}]" if ":" in ip else ip
        resp_status = None
        location = None
        body = b""
        last_err = None
        used_scheme = None
        for scheme in schemes:
            url = f"{scheme}://{literal}{path}"
            ext = {"sni_hostname": host} if scheme == "https" else {}
            try:
                async with client.stream("GET", url, headers={"Host": host, "User-Agent": UA,
                                                               "Accept": "text/html,*/*;q=0.5",
                                                               "Accept-Language": "en-GB,en;q=0.9"},
                                         extensions=ext) as resp:
                    resp_status = resp.status_code
                    location = resp.headers.get("location")
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) >= max_bytes:
                            break
                    enc = resp.charset_encoding or "utf-8"
                used_scheme = scheme
                break
            except Exception as exc:  # connection refused, TLS failure, timeout...
                last_err = type(exc).__name__
                continue
        if used_scheme is None:
            result["error"] = last_err or "unreachable"
            return result

        result["status"] = resp_status
        result["scheme"] = used_scheme
        if resp_status and 300 <= resp_status < 400 and location:
            target = urljoin(f"{used_scheme}://{host}{path}", location)
            parsed = urlparse(target)
            new_host = (parsed.hostname or "").lower()
            if not new_host:
                break
            result["redirects"].append(new_host)
            result["final_host"] = new_host
            if hop == MAX_HOPS - 1:
                break
            if new_host != host:
                try:
                    ips = await resolve(new_host)
                except Exception:
                    result["error"] = "redirect target did not resolve"
                    return result
            host = new_host
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            schemes = [parsed.scheme] if parsed.scheme in ("http", "https") else ["https", "http"]
            continue

        try:
            result["html"] = body.decode(enc, errors="replace")
        except LookupError:
            result["html"] = body.decode("utf-8", errors="replace")
        result["ok"] = bool(resp_status and resp_status < 400)
        return result
    return result


TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
PASSWORD_RE = re.compile(r"""<input[^>]+type\s*=\s*["']?password""", re.I)
TAG_RE = re.compile(r"<script.*?</script>|<style.*?</style>|<[^>]+>", re.I | re.S)
WORD_RE = re.compile(r"[a-z0-9]{3,}")
PARKED_HINTS = (
    "domain is for sale", "buy this domain", "this domain may be for sale", "domain for sale",
    "parked free", "parkingcrew", "sedoparking", "sedo.com", "dan.com", "afternic", "hugedomains",
    "bodis.com", "domain parking", "is parked", "undeveloped.com",
)


def page_title(doc: str) -> str:
    m = TITLE_RE.search(doc or "")
    if not m:
        return ""
    return " ".join(html.unescape(m.group(1)).split())[:140]


def has_login_form(doc: str) -> bool:
    return bool(PASSWORD_RE.search(doc or ""))


def mentions_brand(doc: str, original: str) -> bool:
    """Does the page's title or text use the brand name (e.g. 'paypal')?"""
    brand = original.split(".")[0].lower()
    if len(brand) < 4:
        return False
    low = (page_title(doc) + " " + TAG_RE.sub(" ", (doc or "")[:200_000])).lower()
    return brand in low


def looks_parked(doc: str) -> bool:
    low = (doc or "").lower()
    return any(h in low for h in PARKED_HINTS)


def _shingles(doc: str) -> set[str]:
    words = WORD_RE.findall(TAG_RE.sub(" ", (doc or "").lower()))
    return {" ".join(words[i:i + 3]) for i in range(max(0, len(words) - 2))}


def similarity(a: str, b: str) -> int:
    """0-100. Max of a fuzzy hash (structure) and text shingle overlap (content)."""
    if not a or not b:
        return 0
    score = 0
    try:
        import ppdeep  # pure-python ssdeep, the same idea as dnstwist --lsh

        score = int(ppdeep.compare(ppdeep.hash(a), ppdeep.hash(b)))
    except Exception:
        pass
    sa, sb = _shingles(a), _shingles(b)
    if sa and sb:
        jacc = len(sa & sb) / len(sa | sb)
        score = max(score, int(round(jacc * 100)))
    ta, tb = page_title(a), page_title(b)
    if ta and ta == tb:
        score = max(score, 60)
    return min(score, 100)
