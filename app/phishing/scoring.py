"""Danger score for a registered look-alike domain (0-100) with reasons."""
from __future__ import annotations

VISUAL_FUZZERS = {"homoglyph", "cyrillic"}
TYPO_FUZZERS = {"omission", "repetition", "transposition", "insertion", "replacement",
                "vowel-swap", "addition", "bitsquatting", "hyphenation", "plural"}


def level_for(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def score_finding(f: dict, original: str) -> tuple[int, str, list[str]]:
    reasons: list[str] = []
    s = 10
    reasons.append("Registered look-alike of " + original)

    fuzzer = f.get("fuzzer", "")
    if fuzzer in VISUAL_FUZZERS:
        s += 15
        reasons.append("Uses look-alike characters, hard to spot by eye")
    elif fuzzer in TYPO_FUZZERS:
        s += 8
        reasons.append(f"Typo-squat ({fuzzer})")

    if f.get("mx"):
        s += 15
        reasons.append("Has mail servers (MX): can send/receive phishing email")

    web = f.get("web") or {}
    if web.get("ok"):
        s += 5
        reasons.append("Serves a live website")
        sim = int(web.get("similarity") or 0)
        if sim >= 80:
            s += 35
            reasons.append(f"Page is a near-copy of the real site ({sim}% similar)")
        elif sim >= 50:
            s += 25
            reasons.append(f"Page closely resembles the real site ({sim}% similar)")
        elif sim >= 20:
            s += 10
            reasons.append(f"Page partly resembles the real site ({sim}% similar)")
        if web.get("brand_mention") and not web.get("redirects_to_original"):
            s += 15
            reasons.append("Page uses the real brand's name")
        if web.get("login_form"):
            s += 20
            reasons.append("Page asks for a password")
        if web.get("parked"):
            s -= 10
            reasons.append("Looks parked or for sale (lower immediate risk)")

    if web.get("redirects_to_original"):
        s -= 35
        reasons.append("Redirects to the real site: probably a defensive registration by the owner")

    s = max(0, min(100, s))
    return s, level_for(s), reasons
