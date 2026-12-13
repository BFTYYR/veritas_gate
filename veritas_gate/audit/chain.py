"""Tamper-evident hash chain over the fleet event table (``fleet.db``).

Every accepted event row carries ``seq`` (1, 2, 3 ...), ``prev_hash`` and ``entry_hash = SHA256(prev_hash + canonical_event_json)``; the first row links to
the genesis ``0 * 64``. Editing one byte of a row, deleting or inserting a row, or re-ordering rows breaks the chain at an exact ``seq``. A deleted TAIL is
invisible to the chain alone, so ``verify`` also accepts an externally kept ``anchor`` (the tip hash printed earlier).

Databases written before v3.9 have no chain columns: ``migrate`` adds them (data untouched) and chains the existing rows once, in insertion order.
Pure standard library; the verifier opens the database read-only.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import closing
from dataclasses import asdict, dataclass
from pathlib import Path

GENESIS = "0" * 64
VALID, TAMPERED, UNINITIALIZED = "CHAIN_VALID", "CHAIN_TAMPERED", "CHAIN_UNINITIALIZED"
EVENT_FIELDS = ("endpoint_id", "department", "profile", "app_name", "target_host", "entity_type", "count", "fingerprint_8", "severity", "ts_utc", "aegis_status")
_CHAIN_COLUMNS = (("seq", "INTEGER"), ("prev_hash", "TEXT"), ("entry_hash", "TEXT"))
_SELECT = "SELECT id, seq, prev_hash, entry_hash, " + ", ".join(EVENT_FIELDS) + " FROM fleet_events ORDER BY id"


@dataclass(frozen=True)
class ChainResult:
    status: str
    count: int
    tip_hash: str
    first_bad_seq: int | None = None
    first_bad_id: int | None = None
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status == VALID

    def as_dict(self) -> dict:
        return asdict(self)

    def summary(self) -> dict:
        """The three integers/strings the sealed A4 report carries."""
        return {"status": self.status, "count": self.count, "tip16": self.tip_hash[:16]}


def canonical_event_json(seq: int, values: tuple) -> str:
    """Stable text of one event: sorted keys, ASCII only, no spaces, ``seq`` included so a re-ordered row cannot keep its hash."""
    return json.dumps({"seq": seq, **dict(zip(EVENT_FIELDS, values, strict=True))}, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def entry_hash(prev_hash: str, seq: int, values: tuple) -> str:
    return hashlib.sha256((prev_hash + canonical_event_json(seq, values)).encode("ascii")).hexdigest()


def migrate(conn: sqlite3.Connection) -> int:
    """Idempotent, lossless upgrade of an open (writable) connection. Returns how many pre-chain rows were chained.

    Rows are only back-filled when NO row is chained yet (a genuine pre-v3.9 database); an unchained row found next to chained ones is evidence of an
    outside insert and is left alone so that ``verify`` reports it."""
    have = {row[1] for row in conn.execute("PRAGMA table_info(fleet_events)")}
    for name, kind in _CHAIN_COLUMNS:
        if name not in have:
            conn.execute(f"ALTER TABLE fleet_events ADD COLUMN {name} {kind}")
    conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS fleet_events_seq ON fleet_events (seq)")
    if conn.execute("SELECT COUNT(*) FROM fleet_events WHERE seq IS NOT NULL").fetchone()[0]:
        return 0
    prev, seq = GENESIS, 0
    for row in conn.execute("SELECT id, " + ", ".join(EVENT_FIELDS) + " FROM fleet_events ORDER BY id").fetchall():
        seq += 1
        digest = entry_hash(prev, seq, tuple(row[1:]))
        conn.execute("UPDATE fleet_events SET seq = ?, prev_hash = ?, entry_hash = ? WHERE id = ?", (seq, prev, digest, row[0]))
        prev = digest
    return seq


def tip(conn: sqlite3.Connection) -> tuple[int, str]:
    """(last seq, its entry_hash) or (0, genesis) for an empty chain."""
    row = conn.execute("SELECT seq, entry_hash FROM fleet_events WHERE seq IS NOT NULL ORDER BY seq DESC LIMIT 1").fetchone()
    return (row[0], row[1]) if row else (0, GENESIS)


def link(conn: sqlite3.Connection, row_id: int, values: tuple) -> None:
    """Chain the freshly inserted row ``row_id`` onto the tip (call inside the ingest transaction)."""
    last_seq, last_hash = tip(conn)
    seq = last_seq + 1
    conn.execute("UPDATE fleet_events SET seq = ?, prev_hash = ?, entry_hash = ? WHERE id = ?", (seq, last_hash, entry_hash(last_hash, seq, values), row_id))


def verify(db_path: Path | str, anchor: str | None = None) -> ChainResult:
    """Walk every link from the genesis to the tip. Read-only: the file is opened with ``mode=ro`` and never written."""
    path = Path(db_path)
    if not path.is_file():
        raise ValueError("no fleet database at that path")
    with closing(sqlite3.connect(f"{path.as_uri()}?mode=ro", uri=True, timeout=10)) as conn:
        if not conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fleet_events'").fetchone():
            raise ValueError("not a fleet database (no fleet_events table)")
        have = {row[1] for row in conn.execute("PRAGMA table_info(fleet_events)")}
        if not {name for name, _kind in _CHAIN_COLUMNS} <= have:
            return ChainResult(UNINITIALIZED, 0, GENESIS, reason="pre-v3.9 database: open it once with fleet-report or collector-serve to chain the existing rows")
        rows = conn.execute(_SELECT).fetchall()
    prev, expected = GENESIS, 1
    for row in rows:
        row_id, seq, prev_hash, digest, values = row[0], row[1], row[2], row[3], tuple(row[4:])
        count = expected - 1
        if seq is None or prev_hash is None or digest is None:
            return ChainResult(TAMPERED, count, prev, expected, row_id, "row without chain fields: inserted outside the collector")
        if seq != expected:
            return ChainResult(TAMPERED, count, prev, expected, row_id, "sequence gap or re-order: a row was removed, inserted or moved")
        if prev_hash != prev:
            return ChainResult(TAMPERED, count, prev, seq, row_id, "prev_hash does not match the previous entry")
        if digest != entry_hash(prev, seq, values):
            return ChainResult(TAMPERED, count, prev, seq, row_id, "event content does not match its hash: the row was edited")
        prev, expected = digest, expected + 1
    if anchor is not None and anchor != prev:
        return ChainResult(TAMPERED, expected - 1, prev, None, None, "tip hash differs from the externally kept anchor: tail removed or rewritten")
    return ChainResult(VALID, expected - 1, prev)
