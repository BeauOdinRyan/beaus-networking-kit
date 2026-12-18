"""Runtime settings, all read from environment variables (see .env.example)."""
from __future__ import annotations

import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def _float(name: str, default: float) -> float:
    try:
        return float(_env(name, str(default)))
    except ValueError:
        return default


def _int(name: str, default: int) -> int:
    try:
        return int(_env(name, str(default)))
    except ValueError:
        return default


class Settings:
    def __init__(self) -> None:
        self.data_dir = Path(_env("BNK_DATA_DIR", str(BASE_DIR / "var")))
        self.model_dir = Path(_env("BNK_MODEL_DIR", str(BASE_DIR / "models")))
        self.static_dir = BASE_DIR / "static"

        # Owner-only actions (watchlist edits, test alerts). Empty = disabled.
        self.admin_token = _env("ADMIN_TOKEN")
        # Token the optional laptop agent uses to push flows. Empty = disabled.
        self.ingest_token = _env("INGEST_TOKEN")
        self.discord_webhook = _env("DISCORD_WEBHOOK_URL")

        # Phishing hunter
        self.watch_interval_hours = _float("WATCH_INTERVAL_HOURS", 24.0)
        self.max_permutations = _int("MAX_PERMUTATIONS", 2500)
        self.dns_servers = [s for s in _env("DNS_SERVERS", "1.1.1.1,8.8.8.8,9.9.9.9").split(",") if s]
        self.dns_concurrency = _int("DNS_CONCURRENCY", 80)
        self.scan_rate_limit = _int("SCAN_RATE_LIMIT", 6)  # scans per IP per window
        self.scan_rate_window = _int("SCAN_RATE_WINDOW", 600)  # seconds
        self.max_concurrent_scans = _int("MAX_CONCURRENT_SCANS", 2)
        self.scan_cache_minutes = _int("SCAN_CACHE_MINUTES", 30)

        # Traffic analyst
        self.capture_iface = _env("CAPTURE_IFACE")  # e.g. eth0; empty = no live capture
        # Port 53 excluded: the phishing scanner's own DNS lookups would flood the feed.
        self.capture_filter = _env("CAPTURE_FILTER", "(ip or ip6) and (tcp or udp) and not port 53")
        self.flow_idle_timeout = _float("FLOW_IDLE_TIMEOUT", 10.0)
        self.flow_active_timeout = _float("FLOW_ACTIVE_TIMEOUT", 120.0)
        self.alert_confidence = _float("ALERT_CONFIDENCE", 0.6)
        self.max_upload_bytes = _int("MAX_UPLOAD_BYTES", 8 * 1024 * 1024)

        # Behind Caddy/nginx: trust the proxy's X-Forwarded-For for rate limiting.
        self.trust_proxy = _env("TRUST_PROXY", "0") == "1"
        # Pages allowed to embed the site in a frame (e.g. "https://huggingface.co"). Empty = none.
        self.frame_ancestors = _env("FRAME_ANCESTORS")

        self.data_dir.mkdir(parents=True, exist_ok=True)


settings = Settings()
