"""Static analysis of an Android APK for phishing / banking-trojan traits.

Nothing in the APK is ever executed. We read the binary manifest, the
signing certificate and the raw string data inside the dex files, then score
what we find. The traits come from how real Android phishing and banking
malware works: impersonate a trusted app, ask for SMS (one-time-code theft),
an accessibility service (read and control the screen), screen overlays
(fake login windows on top of real apps), then send loot to a cheap C2 such as
a Telegram bot.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import re
import zipfile
from typing import Callable
from urllib.parse import urlparse

from . import brands

Emit = Callable[[str, dict], None]
NS = "{http://schemas.android.com/apk/res/android}"

MAX_ENTRIES = 20_000
MAX_UNCOMPRESSED = 400 * 1024 * 1024
MAX_RATIO = 150

PERMISSIONS: dict[str, tuple[int, str, str]] = {
    # permission: (weight, group, why it matters)
    "android.permission.RECEIVE_SMS": (12, "SMS", "Can read incoming texts: used to steal one-time login codes"),
    "android.permission.READ_SMS": (12, "SMS", "Can read stored text messages, including bank codes"),
    "android.permission.SEND_SMS": (10, "SMS", "Can send texts: spreading links or premium-rate fraud"),
    "android.permission.SYSTEM_ALERT_WINDOW": (10, "Screen", "Can draw over other apps: fake login overlays"),
    "android.permission.REQUEST_INSTALL_PACKAGES": (8, "System", "Can install further apps (droppers)"),
    "android.permission.READ_CONTACTS": (5, "Personal", "Reads the contact list, often to spread further"),
    "android.permission.READ_CALL_LOG": (6, "Personal", "Reads call history"),
    "android.permission.CALL_PHONE": (6, "Phone", "Can place calls without the dialler"),
    "android.permission.READ_PHONE_STATE": (3, "Phone", "Reads phone number and device identifiers"),
    "android.permission.QUERY_ALL_PACKAGES": (6, "System", "Lists every installed app, e.g. to find banking apps to target"),
    "android.permission.RECEIVE_BOOT_COMPLETED": (3, "System", "Starts itself when the phone boots"),
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": (4, "System", "Asks never to be put to sleep"),
    "android.permission.RECORD_AUDIO": (5, "Personal", "Can record audio"),
    "android.permission.CAMERA": (2, "Personal", "Can use the camera"),
    "android.permission.ACCESS_FINE_LOCATION": (2, "Personal", "Precise location"),
    "android.permission.GET_ACCOUNTS": (4, "Personal", "Lists accounts on the device"),
    "android.permission.USE_FULL_SCREEN_INTENT": (3, "Screen", "Can take over the screen"),
    "android.permission.WRITE_SETTINGS": (4, "System", "Changes system settings"),
    "android.permission.DISABLE_KEYGUARD": (5, "System", "Can disable the lock screen"),
}

URL_RE = re.compile(rb"https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]{4,300}")
NOISE_DOMAINS = (
    "schemas.android.com", "android.com", "w3.org", "apache.org", "googleapis.com", "google.com",
    "gstatic.com", "googlesyntaxhighlighter", "xmlpull.org", "json.org", "ns.adobe.com", "purl.org",
    "github.com", "jetbrains.com", "kotlinlang.org", "xml.org", "mozilla.org", "example.com",
    "crashlytics.com", "firebase.google.com", "play.google.com", "goo.gl",
)
SHORTENERS = ("bit.ly", "tinyurl.com", "t.ly", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "rebrand.ly")
DYNAMIC = ("duckdns.org", "no-ip.", "ddns.net", "ngrok.io", "ngrok-free.app", "trycloudflare.com",
           "serveo.net", "hopto.org", "zapto.org", "000webhostapp.com", "workers.dev", "glitch.me")
CHEAP_TLDS = (".top", ".xyz", ".icu", ".cyou", ".rest", ".cfd", ".sbs", ".click", ".buzz", ".monster", ".shop")


class ApkRejected(ValueError):
    pass


def check_zip(path: str) -> dict:
    """Refuse zip bombs and non-APKs before handing the file to the parser."""
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise ApkRejected("That is not an APK (not a valid zip archive).")
    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_ENTRIES:
            raise ApkRejected("Too many files inside the archive.")
        total = sum(i.file_size for i in infos)
        if total > MAX_UNCOMPRESSED:
            raise ApkRejected("Archive expands to more than 400 MB.")
        for i in infos:
            if i.compress_size and i.file_size / max(1, i.compress_size) > MAX_RATIO and i.file_size > 20_000_000:
                raise ApkRejected("Suspicious compression ratio (possible zip bomb).")
        names = {i.filename for i in infos}
        if "AndroidManifest.xml" not in names:
            raise ApkRejected("No AndroidManifest.xml: this is a zip, not an APK.")
        return {"entries": len(infos), "uncompressed": total,
                "dex_files": sorted(n for n in names if re.fullmatch(r"classes\d*\.dex", n)),
                "native_libs": len([n for n in names if n.startswith("lib/") and n.endswith(".so")])}


def _certificates(a) -> list[dict]:
    from asn1crypto import cms

    certs = []
    for name in a.get_signature_names():  # v1 (JAR) signatures
        try:
            content = cms.ContentInfo.load(a.get_file(name))["content"]
            certs += [c.chosen for c in content["certificates"]]
        except Exception:
            continue
    if not certs:
        try:
            certs = list(a.get_certificates())  # v2/v3 via androguard
        except Exception:
            certs = []
    out = []
    for c in certs[:3]:
        tbs = c["tbs_certificate"]
        nb = tbs["validity"]["not_before"].native
        subject = c.subject.human_friendly
        out.append({
            "subject": subject,
            "issuer": c.issuer.human_friendly,
            "self_signed": c.subject == c.issuer,
            "not_before": nb.isoformat() if nb else None,
            "age_days": (dt.datetime.now(dt.timezone.utc) - nb).days if nb else None,
            "sha256": hashlib.sha256(c.dump()).hexdigest(),
            "debug": "android debug" in subject.lower(),
            "key": f"{c.public_key.algorithm.upper()} {c.public_key.bit_size}",
        })
    return out


def _urls(a, limit: int = 4000) -> list[str]:
    found: set[str] = set()
    dex_iter = a.get_all_dex()
    for dex in dex_iter:
        for m in URL_RE.finditer(dex):
            try:
                found.add(m.group(0).decode("ascii").rstrip(".,;)'\""))
            except UnicodeDecodeError:
                continue
            if len(found) >= limit:
                return sorted(found)
    return sorted(found)


def classify_url(url: str, brand: str | None) -> dict:
    p = urlparse(url)
    host = (p.hostname or "").lower()
    flags: list[str] = []
    try:
        ipaddress.ip_address(host)
        flags.append("raw IP address")
    except ValueError:
        pass
    if host == "api.telegram.org" and "/bot" in p.path:
        flags.append("Telegram bot API (common exfiltration channel)")
    if any(host == s or host.endswith("." + s) for s in SHORTENERS):
        flags.append("URL shortener hides the destination")
    if any(d in host for d in DYNAMIC):
        flags.append("free/dynamic hosting often used for C2")
    if host.endswith(CHEAP_TLDS):
        flags.append("cheap TLD popular with phishing")
    if p.scheme == "http" and host not in ("localhost",):
        flags.append("unencrypted http")
    claimed = brands.find_brand(host.split(":")[0].replace(".", " "))
    if claimed and not brands.is_official_domain(claimed[0], host):
        flags.append(f"uses the {claimed[0]} name but is not a {claimed[0]} domain")
    elif brand and brands.is_official_domain(brand, host):
        flags.append("official domain of the impersonated brand (phishing kits often link the real site)")
    return {"url": url[:300], "host": host, "flags": flags,
            "noise": any(host == n or host.endswith("." + n) for n in NOISE_DOMAINS)}


def inspect(path: str, emit: Emit) -> dict:
    """Run every check, emitting a stage event as each one finishes."""
    from loguru import logger

    logger.remove()  # androguard is very chatty
    from androguard.core.apk import APK

    with open(path, "rb") as fh:
        sha256 = hashlib.sha256(fh.read()).hexdigest()
    zinfo = check_zip(path)
    emit("stage", {"stage": "unpack", "msg": f"Archive OK: {zinfo['entries']} files, "
                                             f"{len(zinfo['dex_files'])} dex, SHA-256 {sha256[:16]}…"})

    try:
        a = APK(path)
    except Exception as exc:
        raise ApkRejected(f"Could not parse the manifest ({type(exc).__name__}).")
    if not a.is_valid_APK():
        raise ApkRejected("The manifest could not be read: not a valid APK.")
    xml = a.get_android_manifest_xml()
    app_el = xml.find("application")
    services = [(s.get(NS + "name") or "", s.get(NS + "permission") or "") for s in xml.iter("service")]
    receivers = [(r.get(NS + "name") or "", r.get(NS + "permission") or "") for r in xml.iter("receiver")]
    launcher = bool(a.get_main_activities())
    label = a.get_app_name() or ""
    identity = {
        "package": a.get_package(), "label": label, "version": a.get_androidversion_name(),
        "min_sdk": _int(a.get_min_sdk_version()), "target_sdk": _int(a.get_target_sdk_version()),
        "activities": len(a.get_activities()), "services": len(services), "receivers": len(receivers),
        "launcher_icon": launcher,
        "cleartext": (app_el.get(NS + "usesCleartextTraffic") or "").lower() == "true" if app_el is not None else False,
        "sha256": sha256, **zinfo,
    }
    emit("stage", {"stage": "manifest", "msg": f"{identity['package']} “{label}” v{identity['version']}, "
                                               f"target SDK {identity['target_sdk']}", "identity": identity})

    perms = sorted(set(a.get_permissions()))
    risky = [{"name": p, "short": p.rsplit(".", 1)[-1], "weight": PERMISSIONS[p][0], "group": PERMISSIONS[p][1],
              "why": PERMISSIONS[p][2]} for p in perms if p in PERMISSIONS]
    components = {
        "accessibility": [n for n, p in services if p == "android.permission.BIND_ACCESSIBILITY_SERVICE"],
        "notification_listener": [n for n, p in services if p == "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"],
        "device_admin": [n for n, p in receivers if p == "android.permission.BIND_DEVICE_ADMIN"],
    }
    emit("stage", {"stage": "permissions", "msg": f"{len(perms)} permissions, {len(risky)} sensitive; "
                                                  f"{len(components['accessibility'])} accessibility service(s)",
                   "permissions": perms, "risky": risky, "components": components})

    certs = _certificates(a)
    emit("stage", {"stage": "certificate",
                   "msg": (f"Signed by “{certs[0]['subject']}”" if certs else "No signing certificate found"),
                   "certificates": certs})

    claimed = brands.find_brand(label, identity["package"].replace(".", " "))
    brand = claimed[0] if claimed else None
    urls = [classify_url(u, brand) for u in _urls(a)]
    interesting = [u for u in urls if not u["noise"]]
    emit("stage", {"stage": "strings", "msg": f"{len(urls)} URLs embedded, {len(interesting)} worth a look, "
                                              f"{sum(1 for u in interesting if u['flags'])} flagged"})

    result = {"identity": identity, "permissions": perms, "risky_permissions": risky,
              "components": components, "certificates": certs,
              "urls": sorted(interesting, key=lambda u: -len(u["flags"]))[:200],
              "url_total": len(urls), "brand": brand,
              "brand_similarity": claimed[1] if claimed else None,
              "official": bool(brand and brands.is_official_package(brand, identity["package"]))}
    result["score"], result["level"], result["reasons"] = score_apk(result)
    emit("stage", {"stage": "verdict", "msg": f"Risk {result['score']}/100 ({result['level']})"})
    return result


def _int(v) -> int | None:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def score_apk(r: dict) -> tuple[int, str, list[dict]]:
    reasons: list[dict] = []

    def add(points: int, text: str, kind: str = "bad") -> None:
        reasons.append({"points": points, "text": text, "kind": kind})

    ident = r["identity"]
    if r["brand"] and not r["official"]:
        add(30, f"Claims to be {r['brand']} (“{ident['label']}”, {ident['package']}) but is not "
                f"{r['brand']}'s official app package")
    elif r["official"]:
        add(-25, f"Package name matches the official {r['brand']} app (still check the certificate)", "good")

    perms = {p["name"] for p in r["risky_permissions"]}
    sms = perms & {"android.permission.RECEIVE_SMS", "android.permission.READ_SMS"}
    if sms:
        add(14, "Can read SMS: the classic way to steal one-time banking codes")
    if r["components"]["accessibility"]:
        add(18, "Declares an accessibility service: can read the screen and tap on the user's behalf")
    if "android.permission.SYSTEM_ALERT_WINDOW" in perms:
        add(10, "Can draw over other apps (fake login overlays)")
    if sms and r["components"]["accessibility"] and "android.permission.SYSTEM_ALERT_WINDOW" in perms:
        add(12, "SMS + accessibility + overlay together: the signature of Android banking trojans")
    if r["components"]["device_admin"]:
        add(10, "Requests device-administrator rights (makes it hard to uninstall)")
    if r["components"]["notification_listener"]:
        add(8, "Reads all notifications (can capture codes from other apps)")
    other = sum(p["weight"] for p in r["risky_permissions"]
                if p["name"] not in {"android.permission.RECEIVE_SMS", "android.permission.READ_SMS",
                                     "android.permission.SYSTEM_ALERT_WINDOW"})
    if other:
        add(min(other, 15), f"{len(r['risky_permissions'])} sensitive permissions in total")

    certs = r["certificates"]
    if not certs:
        add(10, "Not signed with a readable certificate")
    else:
        c = certs[0]
        if c["debug"]:
            add(15, "Signed with an Android debug certificate: never used for real store releases")
        elif c["age_days"] is not None and c["age_days"] < 30:
            add(8, f"Signing certificate created only {c['age_days']} days ago")

    flagged = [u for u in r["urls"] if u["flags"]]
    if any("Telegram bot" in f for u in flagged for f in u["flags"]):
        add(15, "Contains a Telegram bot API endpoint: a cheap channel for sending stolen data")
    if any("is not a" in f for u in flagged for f in u["flags"]):
        add(12, "Embeds look-alike brand domains")
    if any("raw IP" in f for u in flagged for f in u["flags"]):
        add(8, "Talks to a raw IP address over the internet")
    if any(("dynamic" in f or "cheap TLD" in f or "shortener" in f) for u in flagged for f in u["flags"]):
        add(6, "Uses throwaway hosting, cheap domains or link shorteners")

    if ident["target_sdk"] is not None and ident["target_sdk"] < 23:
        add(8, f"Targets Android {ident['target_sdk']} (pre-6.0): permissions are granted at install without prompts")
    if not ident["launcher_icon"]:
        add(8, "No launcher icon: the app can hide after installation")
    if ident["cleartext"]:
        add(3, "Allows unencrypted network traffic")

    score = max(0, min(100, sum(x["points"] for x in reasons)))
    level = "critical" if score >= 70 else "high" if score >= 45 else "medium" if score >= 25 else "low"
    reasons.sort(key=lambda x: -x["points"])
    return score, level, reasons
