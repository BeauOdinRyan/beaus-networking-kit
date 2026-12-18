"""Builds small synthetic APKs for tests and the site's demo button.

They are structurally real enough for static analysis (binary AXML manifest,
a dex-shaped blob holding strings, a v1 PKCS#7 signature) but contain NO
code: nothing in them can run. This lets the analyser be tested end to end
without downloading real malware.
"""
from __future__ import annotations

import datetime as dt
import io
import struct
import zipfile

ANDROID_NS = "http://schemas.android.com/apk/res/android"
# Android framework attribute resource IDs
ATTR_IDS = {
    "label": 0x01010001, "name": 0x01010003, "permission": 0x01010006, "exported": 0x01010010,
    "minSdkVersion": 0x0101020C, "versionCode": 0x0101021B, "versionName": 0x0101021C,
    "targetSdkVersion": 0x01010270, "usesCleartextTraffic": 0x010104EC,
}
T_STRING, T_INT, T_BOOL = 0x03, 0x10, 0x12


class _Axml:
    """Minimal Android binary XML writer."""

    def __init__(self) -> None:
        # attribute names first, so their indices line up with the resource map
        self.strings: list[str] = list(ATTR_IDS)
        self.chunks: list[bytes] = []

    def s(self, text: str) -> int:
        if text not in self.strings:
            self.strings.append(text)
        return self.strings.index(text)

    def start(self, tag: str, attrs: list[tuple[bool, str, object]]) -> None:
        body = b""
        for android, name, value in attrs:
            ns = self.s(ANDROID_NS) if android else 0xFFFFFFFF
            if isinstance(value, bool):
                raw, typ, data = 0xFFFFFFFF, T_BOOL, 0xFFFFFFFF if value else 0
            elif isinstance(value, int):
                raw, typ, data = 0xFFFFFFFF, T_INT, value
            else:
                idx = self.s(str(value))
                raw, typ, data = idx, T_STRING, idx
            body += struct.pack("<IIIHBBI", ns, self.s(name), raw, 8, 0, typ, data)
        # line number, comment, namespace, name, attrStart, attrSize, attrCount, id/class/style index
        head = struct.pack("<IIIIHHHHHH", 1, 0xFFFFFFFF, 0xFFFFFFFF,
                           self.s(tag), 20, 20, len(attrs), 0, 0, 0)
        self.chunks.append(struct.pack("<HHI", 0x0102, 16, 8 + len(head) + len(body)) + head + body)

    def end(self, tag: str) -> None:
        self.chunks.append(struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, self.s(tag)))

    def build(self) -> bytes:
        ns = struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, self.s("android"), self.s(ANDROID_NS))
        ns_end = struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, self.s("android"), self.s(ANDROID_NS))
        # string pool (UTF-16)
        data, offsets = b"", []
        for st in self.strings:
            offsets.append(len(data))
            enc = st.encode("utf-16-le")
            data += struct.pack("<H", len(st)) + enc + b"\x00\x00"
        while len(data) % 4:
            data += b"\x00"
        header_size = 28
        strings_start = header_size + 4 * len(offsets)
        pool = struct.pack("<HHIIIIII", 0x0001, header_size, strings_start + len(data),
                           len(self.strings), 0, 0, strings_start, 0)
        pool += b"".join(struct.pack("<I", o) for o in offsets) + data
        resmap = struct.pack("<HHI", 0x0180, 8, 8 + 4 * len(ATTR_IDS)) + b"".join(
            struct.pack("<I", v) for v in ATTR_IDS.values())
        body = pool + resmap + ns + b"".join(self.chunks) + ns_end
        return struct.pack("<HHI", 0x0003, 8, 8 + len(body)) + body


def _manifest(package: str, label: str, permissions: list[str], accessibility: bool,
              device_admin: bool, launcher: bool, target_sdk: int, cleartext: bool) -> bytes:
    x = _Axml()
    x.start("manifest", [(False, "package", package), (True, "versionCode", 3), (True, "versionName", "1.0.3")])
    x.start("uses-sdk", [(True, "minSdkVersion", 21), (True, "targetSdkVersion", target_sdk)])
    x.end("uses-sdk")
    for p in permissions:
        x.start("uses-permission", [(True, "name", p)])
        x.end("uses-permission")
    x.start("application", [(True, "label", label), (True, "usesCleartextTraffic", cleartext)])
    x.start("activity", [(True, "name", ".MainActivity"), (True, "exported", True)])
    if launcher:
        x.start("intent-filter", [])
        x.start("action", [(True, "name", "android.intent.action.MAIN")])
        x.end("action")
        x.start("category", [(True, "name", "android.intent.category.LAUNCHER")])
        x.end("category")
        x.end("intent-filter")
    x.end("activity")
    if accessibility:
        x.start("service", [(True, "name", ".SyncService"),
                            (True, "permission", "android.permission.BIND_ACCESSIBILITY_SERVICE"),
                            (True, "exported", True)])
        x.end("service")
    if device_admin:
        x.start("receiver", [(True, "name", ".AdminReceiver"),
                             (True, "permission", "android.permission.BIND_DEVICE_ADMIN")])
        x.end("receiver")
    x.start("receiver", [(True, "name", ".SmsReceiver"), (True, "exported", True)])
    x.end("receiver")
    x.end("application")
    x.end("manifest")
    return x.build()


def _fake_dex(strings: list[str]) -> bytes:
    # dex magic + padding + the string data an analyser would find. Not executable.
    blob = b"dex\n035\x00" + b"\x00" * 104
    for s in strings:
        blob += bytes([len(s) & 0x7F]) + s.encode() + b"\x00"
    return blob


def _signature(common_name: str, days_old: int) -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import pkcs7
    from cryptography.x509.oid import NameOID

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days_old)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + dt.timedelta(days=365 * 30)).sign(key, hashes.SHA256()))
    return pkcs7.serialize_certificates([cert], serialization.Encoding.DER)


def build_apk(*, package: str = "com.paypa1.secure.login", label: str = "PayPaI Secure",
              permissions: list[str] | None = None, accessibility: bool = True,
              device_admin: bool = False, launcher: bool = True, target_sdk: int = 22,
              cleartext: bool = True, urls: list[str] | None = None,
              cert_cn: str = "Android Debug", cert_days_old: int = 3) -> bytes:
    if permissions is None:
        permissions = ["android.permission.INTERNET", "android.permission.RECEIVE_SMS",
                       "android.permission.READ_SMS", "android.permission.SYSTEM_ALERT_WINDOW",
                       "android.permission.READ_CONTACTS", "android.permission.RECEIVE_BOOT_COMPLETED"]
    if urls is None:
        urls = ["https://api.telegram.org/bot123456:EXAMPLE/sendMessage",
                "http://185.220.101.4/gate.php", "https://paypal-account-verify.top/login",
                "https://schemas.android.com/apk/res/android"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("AndroidManifest.xml", _manifest(package, label, permissions, accessibility,
                                                    device_admin, launcher, target_sdk, cleartext))
        z.writestr("classes.dex", _fake_dex(urls))
        z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nCreated-By: bnk test factory\r\n\r\n")
        z.writestr("META-INF/CERT.SF", "Signature-Version: 1.0\r\n\r\n")
        z.writestr("META-INF/CERT.RSA", _signature(cert_cn, cert_days_old))
    return buf.getvalue()
