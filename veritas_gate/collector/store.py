"""Fleet database (SQLite WAL): one row per (endpoint, time, app, host, entity, fingerprint), and a summary made of integers only."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from contextlib import closing
from pathlib import Path

from veritas_gate.audit import chain
from veritas_gate.audit.audit_mode import SCORE_HALF_POINT, WEIGHT

SCHEMA = """
CREATE TABLE IF NOT EXISTS fleet_endpoints (
    endpoint_id TEXT PRIMARY KEY, department TEXT NOT NULL, profile TEXT NOT NULL, aegis_status TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, endpoint_id TEXT NOT NULL, department TEXT NOT NULL, profile TEXT NOT NULL, app_name TEXT NOT NULL,
    target_host TEXT NOT NULL, entity_type TEXT NOT NULL, count INTEGER NOT NULL, fingerprint_8 TEXT NOT NULL, severity TEXT NOT NULL,
    ts_utc TEXT NOT NULL, aegis_status TEXT NOT NULL,
    UNIQUE (endpoint_id, ts_utc, app_name, target_host, entity_type, fingerprint_8)
);
CREATE INDEX IF NOT EXISTS fleet_events_endpoint ON fleet_events (endpoint_id);
"""
INSERT_EVENT = ("INSERT OR IGNORE INTO fleet_events (endpoint_id, department, profile, app_name, target_host, entity_type, count, fingerprint_8, severity, ts_utc, aegis_status) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
TOP = 3


class FleetStore:
    """Thread-safe writer: a batch is written in one transaction, so a failed batch leaves no partial rows."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        with closing(self._open()) as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            conn.execute("BEGIN IMMEDIATE")
            try:
                chain.migrate(conn)  # v3.9: adds seq/prev_hash/entry_hash to a pre-chain database and chains its rows once; a no-op afterwards
                conn.execute("COMMIT")
            except sqlite3.Error:
                conn.execute("ROLLBACK")
                raise

    def _open(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self.path), timeout=10, isolation_level=None)

    def ingest(self, rows: list[tuple]) -> tuple[int, int]:
        """(accepted, duplicates). Rows follow schema.FIELDS."""
        with self._lock, closing(self._open()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                accepted = 0
                for row in rows:
                    inserted = conn.execute(INSERT_EVENT, (row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8], row[9], row[10]))
                    accepted += inserted.rowcount
                    if inserted.rowcount:
                        chain.link(conn, inserted.lastrowid, tuple(row[:11]))   # duplicates are ignored and never enter the chain
                    endpoint, department, profile, stamp, aegis = row[0], row[1], row[2], row[9], row[10]
                    known = conn.execute("SELECT last_seen FROM fleet_endpoints WHERE endpoint_id = ?", (endpoint,)).fetchone()
                    if known is None:
                        conn.execute("INSERT INTO fleet_endpoints VALUES (?, ?, ?, ?, ?, ?)", (endpoint, department, profile, aegis, stamp, stamp))
                    elif stamp >= known[0]:
                        conn.execute("UPDATE fleet_endpoints SET department = ?, profile = ?, aegis_status = ?, last_seen = ? WHERE endpoint_id = ?",
                                     (department, profile, aegis, stamp, endpoint))
                    else:
                        conn.execute("UPDATE fleet_endpoints SET first_seen = MIN(first_seen, ?) WHERE endpoint_id = ?", (stamp, endpoint))
                conn.execute("COMMIT")
            except sqlite3.Error:
                conn.execute("ROLLBACK")
                raise
        return accepted, len(rows) - accepted

    def summary(self) -> dict:
        with closing(sqlite3.connect(f"file:{self.path.as_posix()}?mode=ro", uri=True, timeout=10)) as conn:
            summary = summarise(conn)
        summary["chain"] = chain.verify(self.path).summary()   # v3.9: status + count + tip16; part of the dict, so part of every seal
        return summary


def _rank(table: dict[str, dict]) -> list[dict]:
    return sorted(table.values(), key=lambda item: (-item["weighted"], item["name"]))


def summarise(conn: sqlite3.Connection) -> dict:
    """Integers only: weighted = sum(severity weight x count); score = 100 x w / (w + 150) where w is the weighted load per endpoint."""
    endpoints = conn.execute("SELECT endpoint_id, department, aegis_status FROM fleet_endpoints ORDER BY endpoint_id").fetchall()
    rows = conn.execute("SELECT endpoint_id, department, app_name, target_host, entity_type, count, severity FROM fleet_events").fetchall()
    departments: dict[str, dict] = {}
    endpoint_load: dict[str, dict] = {}
    entities: dict[str, dict] = {}
    apps: dict[str, dict] = {}
    for endpoint, department, app, _host, entity, count, severity in rows:
        weighted = WEIGHT.get(severity, 1) * count
        for table, key in ((departments, department), (endpoint_load, endpoint), (apps, app), (entities, entity)):
            slot = table.setdefault(key, {"name": key, "weighted": 0, "count": 0, "severity": severity})
            slot["weighted"] += weighted
            slot["count"] += count
    for endpoint, department, _aegis in endpoints:
        departments.setdefault(department, {"name": department, "weighted": 0, "count": 0, "severity": "low"})
        endpoint_load.setdefault(endpoint, {"name": endpoint, "weighted": 0, "count": 0, "severity": "low"})
    members: dict[str, int] = {}
    for _endpoint, department, _aegis in endpoints:
        members[department] = members.get(department, 0) + 1
    total_weighted = sum(item["weighted"] for item in endpoint_load.values())
    per_endpoint = total_weighted // len(endpoints) if endpoints else 0
    verified = sum(1 for _e, _d, aegis in endpoints if aegis in {"VERIFIED", "VERIFIED_SIGNED"})
    return {
        "endpoints": len(endpoints),
        "events": len(rows),
        "leaks": sum(item["count"] for item in entities.values()),
        "score": 100 * per_endpoint // (per_endpoint + SCORE_HALF_POINT),
        "departments": [{**item, "endpoints": members.get(item["name"], 0)} for item in _rank(departments)][:TOP],
        "top_endpoints": [{"name": item["name"], "weighted": item["weighted"], "count": item["count"]} for item in _rank(endpoint_load)][:TOP],
        "entities": [{"name": item["name"], "count": item["count"], "weighted": item["weighted"]} for item in _rank(entities)],
        "apps": [{"name": item["name"], "count": item["count"], "weighted": item["weighted"]} for item in _rank(apps)][:10],
        "aegis": {"verified": verified, "endpoints": len(endpoints), "pct": 100 * verified // len(endpoints) if endpoints else 0},
    }


def seal_of(summary: dict) -> str:
    return hashlib.sha256(json.dumps(summary, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest()
