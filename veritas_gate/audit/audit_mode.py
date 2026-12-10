"""Passive "Shadow-AI audit-only" mode: look at what employees send to LLM providers, change nothing, store no raw value.

The proxy hands each request body to `AuditSink.observe`, which only queues it; a single worker thread scans it and writes one row per
(entity type, fingerprint) into a local SQLite WAL file (`audit_ledger.db`): UTC time, app name, target host, entity type, count, an 8 hex
fingerprint and a severity. A fingerprint is the first 32 bits of an HMAC under a random salt that lives in RAM only and dies with the
process, so it can tell "the same IBAN twice" apart inside one run but can never be searched for or reversed afterwards. Nothing the user
typed is ever written; the request itself is forwarded untouched and never waits for the database.

Scores are integers only: `exposure_score` maps a weighted count onto 0..100 without any floating point.
"""
from __future__ import annotations

import hashlib
import hmac
import queue
import re
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from veritas_gate.engine.detectors import PolicyLike, detect
from veritas_gate.engine.tokenizer import _json_container

SEVERITY = {"PEM": "critical", "APIKEY": "critical", "JWT": "critical", "IBAN": "high", "TCKN": "high", "CARD": "high",
            "CUSTOM": "medium", "PHONE": "medium", "EMAIL": "low", "SOURCE_CODE": "high", "CONTRACT_CLAUSE": "high",
            "AMOUNT": "medium", "REF": "low"}
WEIGHT = {"critical": 10, "high": 6, "medium": 3, "low": 1}
SEVERITY_ORDER = ("critical", "high", "medium", "low")
SCORE_HALF_POINT = 150  # a weighted total of 150 scores 50/100
CATEGORIES = {
    "Kimlik numarası (TCKN)": ("TCKN",),
    "Finansal veri (IBAN, kart)": ("IBAN", "CARD"),
    "Gizli anahtar ve kimlik bilgisi": ("PEM", "APIKEY", "JWT"),
    "İletişim bilgisi (e-posta, telefon)": ("EMAIL", "PHONE"),
    "Kurum tanımlı veri": ("CUSTOM",),
    "Kaynak kod ve sözleşme": ("SOURCE_CODE", "CONTRACT_CLAUSE"),
    "Tutar ve belge referansı": ("AMOUNT", "REF"),
}
_SAFE = re.compile(r"[^A-Za-z0-9._-]")
_QUEUE_LIMIT = 10_000
_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_utc TEXT NOT NULL,
    app_name TEXT NOT NULL,
    target_host TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    count INTEGER NOT NULL CHECK (count > 0),
    fingerprint_8 TEXT NOT NULL,
    severity TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_events_ts ON audit_events (ts_utc);
CREATE TABLE IF NOT EXISTS audit_meta (key TEXT PRIMARY KEY, value INTEGER NOT NULL DEFAULT 0)
"""
META_KEYS = ("received_events", "written_events", "dropped_events")
_PERSIST = object()  # queue marker: write the pending telemetry counters now


def default_audit_path() -> Path:
    return Path.home() / ".veritas_gate" / "audit_ledger.db"


def clean_label(raw: str | None, fallback: str = "unknown") -> str:
    """App names and hosts come from request headers: keep a short, plain identifier, never free text."""
    label = _SAFE.sub("", (raw or "").split("/", 1)[0].split(" ", 1)[0])[:40]
    return label or fallback


def exposure_score(counts_by_severity: dict[str, int]) -> int:
    """0..100, integer only: 100 * weighted / (weighted + SCORE_HALF_POINT)."""
    weighted = sum(WEIGHT[sev] * n for sev, n in counts_by_severity.items() if sev in WEIGHT)
    return 100 * weighted // (weighted + SCORE_HALF_POINT)


def completeness_pct(received: int, written: int) -> int:
    """Share of received events that were really scanned and recorded, whole percent rounded down (so one lost event never shows 100)."""
    return 100 if received <= 0 else max(0, min(100, 100 * written // received))


def _read_meta(db_path: Path | str) -> dict[str, int]:
    """The persisted telemetry counters (zeros for a database written before v3.4)."""
    counters = dict.fromkeys(META_KEYS, 0)
    if not Path(db_path).is_file():
        return counters
    conn = sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True, timeout=5)
    try:
        counters.update({key: int(value) for key, value in conn.execute("SELECT key, value FROM audit_meta") if key in counters})
    except sqlite3.OperationalError:
        pass
    finally:
        conn.close()
    return counters


def score_label(score: int) -> str:
    return "Kritik" if score >= 75 else "Yüksek" if score >= 50 else "Orta" if score >= 25 else "Düşük"


def _walk(value: Any, rules: PolicyLike | None, out: list, enterprise_kinds: bool = False, kinds: frozenset[str] | None = None) -> None:
    if isinstance(value, str):
        found = detect(value, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)
        if found:
            out.extend(found)
            return
        inner = _json_container(value)
        if inner is not None:
            _walk(inner, rules, out, enterprise_kinds, kinds)
    elif isinstance(value, list):
        for item in value:
            _walk(item, rules, out, enterprise_kinds, kinds)
    elif isinstance(value, dict):
        for item in value.values():
            _walk(item, rules, out, enterprise_kinds, kinds)


@dataclass(frozen=True)
class Observation:
    body: Any
    app_name: str
    target_host: str


class AuditSink:
    """Queue in front, one writer thread behind. `observe` never blocks and never raises into the request path."""

    def __init__(self, path: Path | str | None = None, rules: PolicyLike | None = None, queue_limit: int = _QUEUE_LIMIT,
                 *, enterprise_kinds: bool = False, kinds: frozenset[str] | None = None) -> None:
        self.kinds = kinds  # a policy profile may restrict the counted classes
        self.enterprise_kinds = enterprise_kinds  # also count SOURCE_CODE, CONTRACT_CLAUSE, AMOUNT and REF (the CLI switches it on)
        self.path = Path(path) if path else default_audit_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._rules = rules
        self._salt = secrets.token_bytes(16)  # RAM only: fingerprints cannot be recomputed after the process ends
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=queue_limit)
        self._lock = threading.Lock()
        self._pending = dict.fromkeys(META_KEYS, 0)  # telemetry deltas not yet in the database
        self.dropped = 0
        self.write_errors = 0
        self._conn = self._open()
        self._worker = threading.Thread(target=self._run, name="veritas-audit-writer", daemon=True)
        self._worker.start()

    def _open(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=5, isolation_level=None, check_same_thread=False)
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        for statement in _SCHEMA.split(";"):
            conn.execute(statement)
        for key in META_KEYS:
            conn.execute("INSERT OR IGNORE INTO audit_meta (key, value) VALUES (?, 0)", (key,))
        return conn

    def observe(self, body: Any, app_name: str | None, target_host: str | None) -> bool:
        """Queue a request body for scanning. False when the queue is full (counted in `dropped`); the request goes on either way."""
        with self._lock:
            self._pending["received_events"] += 1
        try:
            self._queue.put_nowait(Observation(body, clean_label(app_name), clean_label(target_host)))
        except queue.Full:
            with self._lock:
                self.dropped += 1
                self._pending["dropped_events"] += 1
            return False
        return True

    def flush(self) -> None:
        """Wait until everything queued so far, and the telemetry counters, have been written."""
        self._queue.put(_PERSIST)
        self._queue.join()

    def _take_pending(self) -> dict[str, int]:
        with self._lock:
            taken, self._pending = self._pending, dict.fromkeys(META_KEYS, 0)
        return taken

    def _give_back(self, delta: dict[str, int]) -> None:
        """Counters that could not be written stay pending (the 'written' counter is only ever added together with its event rows)."""
        with self._lock:
            for key in ("received_events", "dropped_events"):
                self._pending[key] += delta[key]

    def _apply_meta(self, delta: dict[str, int]) -> None:
        for key, amount in delta.items():
            if amount:
                self._conn.execute("UPDATE audit_meta SET value = value + ? WHERE key = ?", (amount, key))

    def _persist_meta(self) -> None:
        delta = self._take_pending()
        if not any(delta.values()):
            return
        try:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._apply_meta(delta)
                self._conn.execute("COMMIT")
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
        except sqlite3.Error:
            self.write_errors += 1
            self._give_back(delta)

    def _lose(self, count: int) -> None:
        """An event that was received but could not be recorded is a dropped event, never a silent one."""
        with self._lock:
            self._pending["dropped_events"] += count
        self._persist_meta()

    def telemetry(self) -> dict[str, int]:
        """Lifetime counters of this ledger (database plus what is still pending in RAM) and the integer completeness percentage."""
        stored = _read_meta(self.path)
        with self._lock:
            counters = {key: stored[key] + self._pending[key] for key in META_KEYS}
        return {**counters, "telemetry_completeness_pct": completeness_pct(counters["received_events"], counters["written_events"])}

    def _fingerprint(self, kind: str, value: str) -> str:
        return hmac.new(self._salt, f"{kind}\x00{value}".encode(), hashlib.sha256).hexdigest()[:8]

    def _run(self) -> None:
        while True:
            item = self._queue.get()
            try:
                if item is None:
                    self._persist_meta()
                    return
                if item is _PERSIST:
                    self._persist_meta()
                    continue
                self._write(item)
            except (sqlite3.Error, RecursionError, ValueError):
                self.write_errors += 1
                self._lose(1)
            finally:
                self._queue.task_done()

    def _write(self, item: Observation) -> None:
        found: list = []
        _walk(item.body, self._rules, found, self.enterprise_kinds, self.kinds)
        tally: dict[tuple[str, str], int] = {}
        for detection in found:
            key = (detection.kind, self._fingerprint(detection.kind, detection.value))
            tally[key] = tally.get(key, 0) + 1
        stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = [(stamp, item.app_name, item.target_host, kind, count, fingerprint, SEVERITY.get(kind, "medium")) for (kind, fingerprint), count in sorted(tally.items())]
        delta = self._take_pending()
        delta["written_events"] += 1  # scanned and recorded (a body without findings is a complete observation too), in the same transaction as its rows
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            if rows:
                self._conn.executemany("INSERT INTO audit_events (ts_utc, app_name, target_host, entity_type, count, fingerprint_8, severity) VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
            self._apply_meta(delta)
            self._conn.execute("COMMIT")
        except BaseException:
            self._conn.execute("ROLLBACK")
            self._give_back(delta)
            raise

    def status(self) -> dict:
        """Counts only: what the cockpit card shows."""
        return {"db": self.path.name, "queued": self._queue.qsize(), "dropped": self.dropped, "write_errors": self.write_errors, **self.telemetry(),
                **window_summary(self.path, days=7)["totals"]}

    def close(self) -> None:
        self._queue.put(None)
        self._worker.join(timeout=10)
        self._conn.close()


def _read_rows(db_path: Path | str, since: str) -> list[tuple]:
    conn = sqlite3.connect(f"file:{Path(db_path).as_posix()}?mode=ro", uri=True, timeout=5)
    try:
        return conn.execute("SELECT ts_utc, app_name, target_host, entity_type, count, fingerprint_8, severity FROM audit_events WHERE ts_utc >= ? ORDER BY id", (since,)).fetchall()
    except sqlite3.OperationalError:
        return []
    finally:
        conn.close()


def _rank(counter: dict[str, int]) -> list[tuple[str, int]]:
    return sorted(counter.items(), key=lambda item: (-item[1], item[0]))


def window_summary(db_path: Path | str, days: int = 7, now: datetime | None = None) -> dict:
    """Aggregate the last `days` days (integers and short labels only; there is nothing else in the database)."""
    now = now or datetime.now(UTC)
    since = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    rows = _read_rows(db_path, since) if Path(db_path).is_file() else []
    by_entity: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    apps: dict[str, dict[str, Any]] = {}
    hosts: dict[str, int] = {}
    unique: set[tuple[str, str]] = set()
    for _ts, app, host, entity, count, fingerprint, severity in rows:
        by_entity[entity] = by_entity.get(entity, 0) + count
        by_severity[severity] = by_severity.get(severity, 0) + count
        hosts[host] = hosts.get(host, 0) + count
        unique.add((entity, fingerprint))
        slot = apps.setdefault(app, {"total": 0, "by_severity": {}, "by_entity": {}, "hosts": {}})
        slot["total"] += count
        slot["by_severity"][severity] = slot["by_severity"].get(severity, 0) + count
        slot["by_entity"][entity] = slot["by_entity"].get(entity, 0) + count
        slot["hosts"][host] = slot["hosts"].get(host, 0) + count
    app_rows = [{"app": app, "total": slot["total"], "score": exposure_score(slot["by_severity"]), "by_entity": dict(_rank(slot["by_entity"])),
                 "hosts": [host for host, _n in _rank(slot["hosts"])]} for app, slot in apps.items()]
    app_rows.sort(key=lambda row: (-row["score"], -row["total"], row["app"]))
    categories = [{"name": name, "count": sum(by_entity.get(kind, 0) for kind in kinds)} for name, kinds in CATEGORIES.items()]
    score = exposure_score(by_severity)
    meta = _read_meta(db_path)
    telemetry = {"received": meta["received_events"], "written": meta["written_events"], "dropped": meta["dropped_events"],
                 "completeness_pct": completeness_pct(meta["received_events"], meta["written_events"])}
    return {"days": days, "since": since, "until": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "telemetry": telemetry,
            "totals": {"events": len(rows), "leaks": sum(by_entity.values()), "distinct_values": len(unique), "score": score, "score_label": score_label(score)},
            "by_entity": dict(_rank(by_entity)), "by_severity": {sev: by_severity.get(sev, 0) for sev in SEVERITY_ORDER},
            "by_host": dict(_rank(hosts)), "apps": app_rows, "categories": categories}

