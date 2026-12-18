import asyncio
import io
import zipfile

import pytest

from app.apps import apk, brands, playstore
from app.apps.sample_apk import build_apk


def _write(tmp_path, data: bytes, name="t.apk") -> str:
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


# --- brand matching ---------------------------------------------------------------
@pytest.mark.parametrize("text,brand", [
    ("PayPal Secure", "PayPal"), ("PayPaI Login", "PayPal"), ("com paypa1 wallet", "PayPal"),
    ("Monzo Bank", "Monzo"), ("Whats App", "WhatsApp"), ("Netf1ix Premium", "Netflix"),
])
def test_find_brand_catches_lookalikes(text, brand):
    hit = brands.find_brand(text)
    assert hit and hit[0] == brand


def test_find_brand_ignores_unrelated():
    assert brands.find_brand("Pocket Notes", "dev beau notes") is None


def test_official_domain_checks_suffix():
    assert brands.is_official_domain("PayPal", "www.paypal.com")
    assert not brands.is_official_domain("PayPal", "paypal.com.verify-account.top")


# --- APK analysis -----------------------------------------------------------------
def test_fake_banking_apk_scores_critical(tmp_path):
    events = []
    r = apk.inspect(_write(tmp_path, build_apk()), lambda e, d: events.append(d["stage"]))
    assert events == ["unpack", "manifest", "permissions", "certificate", "strings", "verdict"]
    assert r["brand"] == "PayPal" and not r["official"]
    assert r["level"] == "critical"
    assert r["components"]["accessibility"]
    assert r["certificates"][0]["debug"]
    hosts = {u["host"] for u in r["urls"]}
    assert "api.telegram.org" in hosts and "schemas.android.com" not in hosts


def test_benign_apk_scores_low(tmp_path):
    data = build_apk(package="dev.beau.notes", label="Pocket Notes", permissions=["android.permission.INTERNET"],
                     accessibility=False, target_sdk=34, cleartext=False,
                     urls=["https://api.pocketnotes.dev/v1"], cert_cn="Beau Dev", cert_days_old=400)
    r = apk.inspect(_write(tmp_path, data), lambda e, d: None)
    assert r["level"] == "low" and r["score"] < 10


def test_official_package_is_credited(tmp_path):
    data = build_apk(package="com.paypal.android.p2pmobile", label="PayPal", permissions=["android.permission.INTERNET"],
                     accessibility=False, target_sdk=34, cleartext=False, urls=[], cert_cn="PayPal", cert_days_old=3000)
    r = apk.inspect(_write(tmp_path, data), lambda e, d: None)
    assert r["official"] and r["level"] == "low"


def test_hidden_launcher_is_flagged(tmp_path):
    r = apk.inspect(_write(tmp_path, build_apk(launcher=False)), lambda e, d: None)
    assert any("launcher" in x["text"] for x in r["reasons"])


def test_rejects_non_zip(tmp_path):
    with pytest.raises(apk.ApkRejected):
        apk.check_zip(_write(tmp_path, b"MZ" + b"\x00" * 500))


def test_rejects_zip_without_manifest(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("hello.txt", "hi")
    with pytest.raises(apk.ApkRejected, match="not an APK"):
        apk.check_zip(_write(tmp_path, buf.getvalue()))


def test_rejects_zip_bomb(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", b"\x00" * 10)
        z.writestr("bomb.bin", b"\x00" * (30 * 1024 * 1024))
    with pytest.raises(apk.ApkRejected, match="zip bomb"):
        apk.check_zip(_write(tmp_path, buf.getvalue()))


@pytest.mark.parametrize("url,flag", [
    ("http://185.220.101.4/gate.php", "raw IP"),
    ("https://api.telegram.org/bot1:x/sendMessage", "Telegram"),
    ("https://bit.ly/abc", "shortener"),
    ("https://evil.duckdns.org/x", "dynamic"),
    ("https://paypal-login.top/", "not a PayPal domain"),
])
def test_url_flags(url, flag):
    assert any(flag in f for f in apk.classify_url(url, None)["flags"])


# --- Play Store scoring (no network) ------------------------------------------------
def _app(**kw):
    base = {"appId": "x.y", "title": "", "developer": "Someone", "installs": "1,000+", "icon_similarity": None}
    base.update(kw)
    return base


def test_official_publisher_scores_zero():
    s, level, _ = playstore.score_app(_app(appId="com.paypal.android.p2pmobile", title="PayPal", developer="PayPal Mobile"),
                                      "PayPal", {"PayPal Mobile"}, {"com.paypal.android.p2pmobile"})
    assert level == "official" and s == 0


def test_copycat_with_same_icon_is_critical():
    s, level, reasons = playstore.score_app(
        _app(title="PayPal Secure Login", developer="Fast Apps 99", icon_similarity=95, developerEmail="fast99@gmail.com"),
        "PayPal", {"PayPal Mobile"}, set())
    assert level == "critical" and any("Icon" in r for r in reasons)


def test_guide_app_is_capped():
    s, level, reasons = playstore.score_app(_app(title="How to Create PayPal Account", icon_similarity=30),
                                            "PayPal", {"PayPal Mobile"}, set())
    assert s <= 40 and any("third-party" in r for r in reasons)


def test_icon_similarity():
    assert playstore.icon_similarity(0, 0) == 100
    assert playstore.icon_similarity(0, (1 << 64) - 1) == 0
    assert playstore.icon_similarity(None, 5) is None


def test_search_with_mocked_store(monkeypatch):
    import google_play_scraper as gps

    def fake_search(q, **kw):
        return [
            {"appId": "com.paypal.android.p2pmobile", "title": "PayPal", "developer": "PayPal Mobile", "icon": None, "installs": "500,000,000+"},
            {"appId": "com.fake.paypal", "title": "PayPal Login Secure", "developer": "Fast Apps", "icon": None, "installs": "500+"},
            {"appId": "com.other", "title": "Calculator", "developer": "Calc Co", "icon": None, "installs": "1,000,000+"},
        ]

    monkeypatch.setattr(gps, "search", fake_search)
    monkeypatch.setattr(gps, "app", lambda app_id, **kw: {"developerEmail": "x@gmail.com", "released": "Jan 1, 2020"})
    monkeypatch.setattr(playstore, "_cache", {})
    real_sleep = asyncio.sleep
    monkeypatch.setattr(playstore.asyncio, "sleep", lambda *_: real_sleep(0))
    events = []
    r = asyncio.run(playstore.search_lookalikes("PayPal", "gb", lambda e, d: events.append(e)))
    by_id = {a["appId"]: a for a in r["apps"]}
    assert by_id["com.paypal.android.p2pmobile"]["level"] == "official"
    assert by_id["com.fake.paypal"]["level"] in ("high", "critical")
    assert "candidate" in events and r["official_developers"] == ["PayPal Mobile"]


def test_bare_brand_title_is_high_and_big_apps_ignore_icon():
    s, level, reasons = playstore.score_app(_app(title="MONZO", developer="EasyTor", installs="100+"),
                                            "Monzo", {"Monzo"}, set())
    assert level in ("high", "critical") and any("brand name and nothing else" in r for r in reasons)
    s2, _, _ = playstore.score_app(_app(title="Chase Mobile", installs="50,000,000+", icon_similarity=80),
                                   "Monzo", {"Monzo"}, set())
    assert s2 == 0
