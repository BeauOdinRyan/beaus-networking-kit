"""Tiny SQLite layer. One connection, guarded by a lock; every query is short."""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from typing import Any

from .config import settings

_lock = threading.Lock()
_conn: sqlite3.Connection | None = None

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'web',
    status TEXT NOT NULL,
    created_at REAL NOT NULL,
    finished_at REAL,
    total INTEGER DEFAULT 0,
    checked INTEGER DEFAULT 0,
    registered INTEGER DEFAULT 0,
    error TEXT
);
CREATE INDEX IF NOT EXISTS idx_scans_domain ON scans(domain, created_at);
CREATE TABLE IF NOT EXISTS findings (
    scan_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    data TEXT NOT NULL,
    score INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (scan_id, domain)
);
CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT UNIQUE NOT NULL,
    added_at REAL NOT NULL,
    last_run REAL,
    last_scan_id TEXT,
    known TEXT NOT NULL DEFAULT '[]',
    baseline_done INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at REAL NOT NULL,
    watched_domain TEXT NOT NULL,
    lookalike TEXT NOT NULL,
    score INTEGER NOT NULL,
    level TEXT NOT NULL,
    data TEXT NOT NULL,
    notified INTEGER NOT NULL DEFAULT 0
);
"""


def init(path: str | None = None) -> None:
    global _conn
    db_path = path or str(settings.data_dir / "bnk.db")
    _conn = sqlite3.connect(db_path, check_same_thread=False)
    _conn.row_factory = sqlite3.Row
    with _lock:
        _conn.executescript(SCHEMA)
        _conn.execute("PRAGMA journal_mode=WAL")
        # Scans interrupted by a restart can never finish.
        _conn.execute(
            "UPDATE scans SET status='error', error='Server restarted during scan' WHERE status='running'"
        )
        _conn.commit()


def _c() -> sqlite3.Connection:
    if _conn is None:
        init()
    assert _conn is not None
    return _conn


def execute(sql: str, params: tuple | list = ()) -> int:
    with _lock:
        cur = _c().execute(sql, params)
        _c().commit()
        return cur.lastrowid or 0


def query(sql: str, params: tuple | list = ()) -> list[dict[str, Any]]:
    with _lock:
        return [dict(r) for r in _c().execute(sql, params).fetchall()]


def one(sql: str, params: tuple | list = ()) -> dict[str, Any] | None:
    rows = query(sql, params)
    return rows[0] if rows else None


# ---- scans -------------------------------------------------------------

def create_scan(scan_id: str, domain: str, source: str) -> None:
    execute(
        "INSERT INTO scans (id, domain, source, status, created_at) VALUES (?,?,?,?,?)",
        (scan_id, domain, source, "running", time.time()),
    )


def update_scan(scan_id: str, **fields: Any) -> None:
    if not fields:
        return
    cols = ", ".join(f"{k}=?" for k in fields)
    execute(f"UPDATE scans SET {cols} WHERE id=?", (*fields.values(), scan_id))


def save_finding(scan_id: str, finding: dict[str, Any]) -> None:
    execute(
        "INSERT OR REPLACE INTO findings (scan_id, domain, data, score) VALUES (?,?,?,?)",
        (scan_id, finding["domain"], json.dumps(finding), int(finding.get("score", 0))),
    )


def get_scan(scan_id: str) -> dict[str, Any] | None:
    scan = one("SELECT * FROM scans WHERE id=?", (scan_id,))
    if not scan:
        return None
    rows = query("SELECT data FROM findings WHERE scan_id=? ORDER BY score DESC", (scan_id,))
    scan["findings"] = [json.loads(r["data"]) for r in rows]
    return scan


def recent_scan_for(domain: str, max_age_s: float) -> dict[str, Any] | None:
    return one(
        "SELECT * FROM scans WHERE domain=? AND status='done' AND source='web' AND created_at>? "
        "ORDER BY created_at DESC LIMIT 1",
        (domain, time.time() - max_age_s),
    )


# ---- watchlist & alerts ------------------------------------------------

def watchlist() -> list[dict[str, Any]]:
    rows = query("SELECT * FROM watchlist ORDER BY domain")
    for r in rows:
        r["known"] = json.loads(r["known"])
        r["alert_count"] = (one(
            "SELECT COUNT(*) AS n FROM alerts WHERE watched_domain=?", (r["domain"],)
        ) or {"n": 0})["n"]
    return rows


def add_watch(domain: str) -> int:
    return execute("INSERT INTO watchlist (domain, added_at) VALUES (?,?)", (domain, time.time()))


def remove_watch(watch_id: int) -> None:
    execute("DELETE FROM watchlist WHERE id=?", (watch_id,))


def get_watch(watch_id: int) -> dict[str, Any] | None:
    row = one("SELECT * FROM watchlist WHERE id=?", (watch_id,))
    if row:
        row["known"] = json.loads(row["known"])
    return row


def update_watch(watch_id: int, **fields: Any) -> None:
    if "known" in fields:
        fields["known"] = json.dumps(sorted(fields["known"]))
    cols = ", ".join(f"{k}=?" for k in fields)
    execute(f"UPDATE watchlist SET {cols} WHERE id=?", (*fields.values(), watch_id))


def add_alert(watched: str, lookalike: str, score: int, level: str, data: dict) -> int:
    return execute(
        "INSERT INTO alerts (created_at, watched_domain, lookalike, score, level, data) VALUES (?,?,?,?,?,?)",
        (time.time(), watched, lookalike, score, level, json.dumps(data)),
    )


def mark_notified(alert_id: int) -> None:
    execute("UPDATE alerts SET notified=1 WHERE id=?", (alert_id,))


def alerts(limit: int = 50) -> list[dict[str, Any]]:
    rows = query("SELECT * FROM alerts ORDER BY created_at DESC LIMIT ?", (limit,))
    for r in rows:
        r["data"] = json.loads(r["data"])
    return rows
