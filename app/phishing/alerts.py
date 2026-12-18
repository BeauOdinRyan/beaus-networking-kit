"""Discord webhook alerts (the webhook URL comes only from server config)."""
from __future__ import annotations

import logging

import httpx

from ..config import settings

log = logging.getLogger("bnk.alerts")
COLOURS = {"critical": 0xFF3B5C, "high": 0xFF8A3D, "medium": 0xF5C542, "low": 0x4FD1C5}
ALLOWED_PREFIXES = ("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/")


def enabled() -> bool:
    return settings.discord_webhook.startswith(ALLOWED_PREFIXES)


async def send_discord(title: str, description: str, level: str = "low",
                       fields: list[tuple[str, str]] | None = None) -> bool:
    if not enabled():
        return False
    embed = {
        "title": title[:250],
        "description": description[:3500],
        "color": COLOURS.get(level, 0x4FD1C5),
        "fields": [{"name": k[:250], "value": (v or "-")[:1000], "inline": True} for k, v in (fields or [])],
        "footer": {"text": "Beau's Networking Kit · Domain Watch"},
    }
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.post(settings.discord_webhook,
                                     json={"username": "Beau's Networking Kit", "embeds": [embed]})
            return resp.status_code < 300
    except httpx.HTTPError as exc:
        log.warning("discord alert failed: %s", exc)
        return False


async def alert_new_lookalike(watched: str, f: dict) -> bool:
    web = f.get("web") or {}
    return await send_discord(
        f"New look-alike of {watched}: {f.get('display') or f['domain']}",
        "\n".join("• " + r for r in f.get("reasons", [])),
        f.get("level", "low"),
        [("Risk", f"{f.get('score', 0)}/100 ({f.get('level')})"),
         ("IP", ", ".join(f.get("a", [])[:2]) or "-"),
         ("Mail (MX)", "yes" if f.get("mx") else "no"),
         ("Page title", web.get("title") or "-")],
    )
