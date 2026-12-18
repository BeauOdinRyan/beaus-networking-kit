import asyncio

import httpx
import pytest

from app.phishing import netsafe
from app.phishing.scoring import score_finding


@pytest.mark.parametrize("raw,expected", [
    ("Example.com", "example.com"),
    ("https://www.Example.com/login?x=1", "example.com"),
    ("user@mail.example.co.uk:443/path", "mail.example.co.uk"),
    ("bücher.de", "xn--bcher-kva.de"),
])
def test_normalise_domain(raw, expected):
    assert netsafe.normalise_domain(raw) == expected


@pytest.mark.parametrize("raw", ["", "localhost", "127.0.0.1", "not a domain", "-bad-.com", "a" * 300 + ".com"])
def test_normalise_domain_rejects(raw):
    with pytest.raises(ValueError):
        netsafe.normalise_domain(raw)


@pytest.mark.parametrize("ip,public", [
    ("8.8.8.8", True), ("127.0.0.1", False), ("10.1.2.3", False), ("169.254.169.254", False),
    ("192.168.0.1", False), ("100.64.0.1", False), ("::1", False), ("fd00::1", False),
    ("2606:4700:4700::1111", True), ("0.0.0.0", False), ("garbage", False),
])
def test_is_public_ip(ip, public):
    assert netsafe.is_public_ip(ip) is public


def test_fetch_refuses_private_targets_without_connecting():
    """SSRF guard: a look-alike resolving to internal addresses is never contacted."""
    called = []

    def handler(request):
        called.append(request.url)
        return httpx.Response(200, text="secret")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await netsafe.fetch_page(client, "evil.example", ["127.0.0.1", "169.254.169.254"],
                                            resolve=lambda n: asyncio.sleep(0, result=[]))

    res = asyncio.run(run())
    assert not res["ok"] and res["error"] == "no public IP address"
    assert called == []


def test_redirect_to_private_ip_is_blocked():
    def handler(request):
        return httpx.Response(302, headers={"location": "http://internal.example/admin"})

    async def resolve(name):
        return ["10.0.0.5"]

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await netsafe.fetch_page(client, "lookalike.example", ["93.184.216.34"], resolve)

    res = asyncio.run(run())
    assert res["redirects"] == ["internal.example"]
    assert res["error"] == "no public IP address" and not res["ok"]


def test_fetch_pins_ip_and_sends_host_header():
    seen = {}

    def handler(request):
        seen["host"] = request.url.host
        seen["header"] = request.headers["host"]
        return httpx.Response(200, html="<title>Sign in</title><input type=password>")

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await netsafe.fetch_page(client, "paypa1.example", ["93.184.216.34"], resolve=None)

    res = asyncio.run(run())
    assert seen == {"host": "93.184.216.34", "header": "paypa1.example"}
    assert res["ok"] and netsafe.has_login_form(res["html"])


def test_similarity_and_brand():
    a = "<html><title>Acme Bank login</title><p>Welcome to Acme Bank online banking. Sign in to manage your accounts securely today.</p></html>"
    assert netsafe.similarity(a, a) >= 90
    assert netsafe.similarity(a, "<html><p>Completely unrelated gardening tips and recipes for spring</p></html>") < 20
    assert netsafe.mentions_brand(a, "acmebank.com") is False
    assert netsafe.mentions_brand("<title>PayPal login</title>", "paypal.com") is True


def test_scoring_orders_risk_sensibly():
    base = {"fuzzer": "homoglyph", "mx": ["mx.example"], "a": ["1.2.3.4"]}
    clone = dict(base, web={"ok": True, "similarity": 92, "login_form": True, "brand_mention": True})
    parked = dict(base, mx=[], fuzzer="tld-swap", web={"ok": True, "similarity": 0, "parked": True})
    defensive = dict(base, web={"ok": True, "similarity": 95, "redirects_to_original": True})
    s_clone, lvl_clone, reasons = score_finding(clone, "acme.com")
    s_parked, _, _ = score_finding(parked, "acme.com")
    s_def, _, _ = score_finding(defensive, "acme.com")
    assert lvl_clone == "critical" and s_clone == 100
    assert any("password" in r for r in reasons)
    assert s_parked < 25
    assert s_def < s_clone - 30
