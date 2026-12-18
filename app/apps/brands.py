"""Brands that phishing apps commonly impersonate, with their official Android
package names and web domains. Used to spot "claims to be X but is not X".

Only packages verified on Google Play are listed. Unknown brands still work:
the Play Store search infers the official publisher from the top result.
"""
from __future__ import annotations

import difflib
import re
import unicodedata

BRANDS: dict[str, dict] = {
    "PayPal": {"aliases": ["paypal"], "packages": ["com.paypal.android.p2pmobile", "com.paypal.merchant.client"],
               "domains": ["paypal.com", "paypal.me", "paypalobjects.com"]},
    "WhatsApp": {"aliases": ["whatsapp"], "packages": ["com.whatsapp", "com.whatsapp.w4b"],
                 "domains": ["whatsapp.com", "whatsapp.net"]},
    "Instagram": {"aliases": ["instagram"], "packages": ["com.instagram.android"], "domains": ["instagram.com"]},
    "Facebook": {"aliases": ["facebook"], "packages": ["com.facebook.katana", "com.facebook.lite"],
                 "domains": ["facebook.com", "fbcdn.net"]},
    "Netflix": {"aliases": ["netflix"], "packages": ["com.netflix.mediaclient"], "domains": ["netflix.com"]},
    "Gmail": {"aliases": ["gmail"], "packages": ["com.google.android.gm"], "domains": ["google.com", "gmail.com"]},
    "Google Authenticator": {"aliases": ["google authenticator"], "packages": ["com.google.android.apps.authenticator2"],
                             "domains": ["google.com"]},
    "Microsoft Authenticator": {"aliases": ["microsoft authenticator"], "packages": ["com.azure.authenticator"],
                                "domains": ["microsoft.com"]},
    "Revolut": {"aliases": ["revolut"], "packages": ["com.revolut.revolut"], "domains": ["revolut.com"]},
    "Monzo": {"aliases": ["monzo"], "packages": ["co.uk.getmondo"], "domains": ["monzo.com"]},
    "Coinbase": {"aliases": ["coinbase"], "packages": ["com.coinbase.android"], "domains": ["coinbase.com"]},
    "Binance": {"aliases": ["binance"], "packages": ["com.binance.dev"], "domains": ["binance.com"]},
    "Amazon": {"aliases": ["amazon"], "packages": ["com.amazon.mShop.android.shopping"], "domains": ["amazon.com", "amazon.co.uk"]},
    "Telegram": {"aliases": ["telegram"], "packages": ["org.telegram.messenger"], "domains": ["telegram.org", "t.me"]},
    "Signal": {"aliases": ["signal messenger"], "packages": ["org.thoughtcrime.securesms"], "domains": ["signal.org"]},
    "Snapchat": {"aliases": ["snapchat"], "packages": ["com.snapchat.android"], "domains": ["snapchat.com"]},
    "TikTok": {"aliases": ["tiktok"], "packages": ["com.zhiliaoapp.musically"], "domains": ["tiktok.com"]},
    "Spotify": {"aliases": ["spotify"], "packages": ["com.spotify.music"], "domains": ["spotify.com"]},
    "Chase": {"aliases": ["chase bank", "chase mobile"], "packages": ["com.chase.sig.android"], "domains": ["chase.com"]},
    "Cash App": {"aliases": ["cash app", "cashapp"], "packages": ["com.squareup.cash"], "domains": ["cash.app"]},
    "Venmo": {"aliases": ["venmo"], "packages": ["com.venmo"], "domains": ["venmo.com"]},
}

# Characters attackers swap in for look-alikes (digits, Cyrillic, Greek).
CONFUSABLES = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "|": "l",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ӏ": "l", "ԁ": "d",
    "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t",
})


def skeleton(text: str) -> str:
    """Lower-case, strip accents, map look-alike characters, keep letters only."""
    # A capital I after a lower-case letter is the classic "PayPaI" swap for l.
    t = re.sub(r"(?<=[a-z])I", "l", text or "")
    t = unicodedata.normalize("NFKD", t).lower().translate(CONFUSABLES)
    t = "".join(c for c in t if not unicodedata.combining(c))
    return re.sub(r"[^a-z]", "", t)


def find_brand(*texts: str) -> tuple[str, float] | None:
    """Which brand (if any) do these strings claim to be? Returns (brand, similarity)."""
    best: tuple[str, float] | None = None
    sk_texts = [skeleton(t) for t in texts if t]
    for brand, info in BRANDS.items():
        for alias in info["aliases"]:
            a = skeleton(alias)
            for s in sk_texts:
                if a and a in s:
                    score = 1.0
                else:
                    # fuzzy: compare against every window of the same length (catches "paypa1" → "paypal")
                    score = max((difflib.SequenceMatcher(None, a, s[i:i + len(a)]).ratio()
                                 for i in range(max(1, len(s) - len(a) + 1))), default=0.0)
                if score >= 0.84 and (best is None or score > best[1]):
                    best = (brand, round(score, 2))
    return best


def is_official_package(brand: str, package: str) -> bool:
    return package in BRANDS.get(brand, {}).get("packages", [])


def is_official_domain(brand: str, domain: str) -> bool:
    return any(domain == d or domain.endswith("." + d) for d in BRANDS.get(brand, {}).get("domains", []))
