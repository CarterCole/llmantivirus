"""SQLite storage for incidents, cached verdicts and hash lists."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

from llmantivirus.models import Incident, Verdict

SCHEMA = """
CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY,
    key TEXT NOT NULL,
    created REAL NOT NULL,
    updated REAL NOT NULL,
    status TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS incidents_key ON incidents(key);
CREATE INDEX IF NOT EXISTS incidents_created ON incidents(created);
CREATE TABLE IF NOT EXISTS verdict_cache (
    key TEXT PRIMARY KEY,
    verdict TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS hashes (
    sha256 TEXT PRIMARY KEY,
    list TEXT NOT NULL CHECK (list IN ('block', 'allow')),
    reason TEXT,
    created REAL NOT NULL
);
"""


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.RLock()
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ------------------------------------------------------------ incidents
    def save_incident(self, inc: Incident) -> None:
        inc.updated = time.time()
        with self._lock:
            self._db.execute(
                "INSERT OR REPLACE INTO incidents (id, key, created, updated, status, severity, title, body)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (inc.id, inc.finding.key, inc.created, inc.updated, inc.status, inc.severity, inc.title,
                 json.dumps(inc.to_dict(), default=str)),
            )

    def get_incident(self, incident_id: str) -> Incident | None:
        with self._lock:
            row = self._db.execute("SELECT body FROM incidents WHERE id = ?", (incident_id,)).fetchone()
        return Incident.from_dict(json.loads(row["body"])) if row else None

    def list_incidents(self, limit: int = 100, status: str | None = None) -> list[Incident]:
        q = "SELECT body FROM incidents"
        args: tuple = ()
        if status:
            q += " WHERE status = ?"
            args = (status,)
        q += " ORDER BY created DESC LIMIT ?"
        with self._lock:
            rows = self._db.execute(q, args + (limit,)).fetchall()
        return [Incident.from_dict(json.loads(r["body"])) for r in rows]

    def latest_for_key(self, key: str) -> Incident | None:
        with self._lock:
            row = self._db.execute("SELECT body FROM incidents WHERE key = ? ORDER BY created DESC LIMIT 1",
                                   (key,)).fetchone()
        return Incident.from_dict(json.loads(row["body"])) if row else None

    def counts(self) -> dict:
        with self._lock:
            rows = self._db.execute("SELECT status, COUNT(*) AS n FROM incidents GROUP BY status").fetchall()
        return {r["status"]: r["n"] for r in rows}

    # -------------------------------------------------------- verdict cache
    def cache_verdict(self, key: str, verdict: Verdict) -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO verdict_cache (key, verdict, created) VALUES (?, ?, ?)",
                             (key, json.dumps(verdict.to_dict()), time.time()))

    def cached_verdict(self, key: str, max_age_days: float) -> Verdict | None:
        with self._lock:
            row = self._db.execute("SELECT verdict, created FROM verdict_cache WHERE key = ?", (key,)).fetchone()
        if not row or time.time() - row["created"] > max_age_days * 86400:
            return None
        v = Verdict.from_dict(json.loads(row["verdict"]))
        v.source = "cache"
        return v

    def forget_verdict(self, key: str) -> None:
        with self._lock:
            self._db.execute("DELETE FROM verdict_cache WHERE key = ?", (key,))

    # ---------------------------------------------------------- hash lists
    def set_hash(self, sha256: str, list_name: str, reason: str = "") -> None:
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO hashes (sha256, list, reason, created) VALUES (?, ?, ?, ?)",
                             (sha256.lower(), list_name, reason, time.time()))

    def hash_list(self, sha256: str) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT list FROM hashes WHERE sha256 = ?", (sha256.lower(),)).fetchone()
        return row["list"] if row else None
