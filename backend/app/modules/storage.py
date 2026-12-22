"""Isolated SQLite persistence for modular scanners (separate from history.sqlite3)."""

from __future__ import annotations

import json
import sqlite3
import threading
from pathlib import Path

MODULE_SCHEMA = """
CREATE TABLE IF NOT EXISTS module_scans (
    id TEXT PRIMARY KEY,
    created_utc TEXT NOT NULL,
    module TEXT NOT NULL,
    target_summary TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    confidence REAL,
    source TEXT NOT NULL DEFAULT 'web',
    linked_url_scan_id TEXT,
    result_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_module_scans_created ON module_scans(created_utc DESC);
CREATE INDEX IF NOT EXISTS idx_module_scans_module_created ON module_scans(module, created_utc DESC);
"""


class ModuleStore:
    """Thread-safe WAL SQLite store for all new platform modules."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.executescript(MODULE_SCHEMA)
            self._conn.commit()

    def add(self, record: dict) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO module_scans "
                "(id, created_utc, module, target_summary, verdict, risk_score, confidence, source, linked_url_scan_id, result_json) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (
                    record["id"],
                    record["created_utc"],
                    record["module"],
                    record["target_summary"],
                    record["verdict"],
                    int(record["risk_score"]),
                    record.get("confidence"),
                    record.get("source", "web"),
                    record.get("linked_url_scan_id"),
                    json.dumps(record),
                ),
            )
            self._conn.commit()

    def recent(self, module: str | None = None, limit: int = 20) -> list[dict]:
        with self._lock:
            if module:
                rows = self._conn.execute(
                    "SELECT id, created_utc, module, target_summary, verdict, risk_score, confidence, source, linked_url_scan_id "
                    "FROM module_scans WHERE module=? ORDER BY created_utc DESC LIMIT ?",
                    (module, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT id, created_utc, module, target_summary, verdict, risk_score, confidence, source, linked_url_scan_id "
                    "FROM module_scans ORDER BY created_utc DESC LIMIT ?",
                    (limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get(self, scan_id: str) -> dict | None:
        with self._lock:
            row = self._conn.execute("SELECT result_json FROM module_scans WHERE id=?", (scan_id,)).fetchone()
        return json.loads(row["result_json"]) if row else None

    def stats(self) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute("SELECT module, COUNT(*) c FROM module_scans GROUP BY module").fetchall()
        return {r["module"]: r["c"] for r in rows}

    def prune(self, keep: int = 500) -> None:
        with self._lock:
            self._conn.execute(
                "DELETE FROM module_scans WHERE id NOT IN ("
                "SELECT id FROM module_scans ORDER BY created_utc DESC LIMIT ?)",
                (keep,),
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()
