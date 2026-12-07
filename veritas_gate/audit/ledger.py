"""Append-only, hash-chained audit ledger (SQLite WAL). It stores counts and metadata, never a raw value.

entry_hash = sha256(prev_hash + canonical_payload). Editing, deleting or re-ordering any row breaks the chain and
`verify_chain()` reports TAMPER_DETECTED. A deleted *tail* cannot be seen by the chain alone, so `verify_chain`
also accepts an externally kept `expected_head` (printed by `export-report`) and compares it.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import weakref
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from veritas_gate.engine.detectors import ALL_KINDS

GENESIS = "0" * 64
ACTIONS = ("ALLOWED", "AUDITED", "REDACTED", "BLOCKED", "CLIPBOARD_MASKED", "CLIPBOARD_UNMASKED", "UPSTREAM_ERROR",
           "TOOL_POISONING", "MCP_RUG_PULL_DETECTED", "EXFIL_BEACON",
           "FILE_MASKED", "FILE_UNMASKED", "FILE_REJECTED", "PROVIDER_DENIED", "QUOTA_EXCEEDED")
MODES = ("AUDIT_ONLY", "REDACT_FORWARD", "BLOCK_ON_LEAK")
OK, TAMPER = "OK", "TAMPER_DETECTED"
COUNT_KINDS = (*ALL_KINDS, "IDPI", "EXFIL")  # IDPI: indirect prompt-injection patterns found in MCP tool output

_SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger (
    seq INTEGER PRIMARY KEY,
    ts TEXT NOT NULL,
    session_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    policy_mode TEXT NOT NULL,
    entity_counts_json TEXT NOT NULL,
    action TEXT NOT NULL,
    prev_hash TEXT NOT NULL,
    entry_hash TEXT NOT NULL
)
"""


@dataclass(frozen=True)
class ChainResult:
    status: str
    entries: int
    head_hash: str
    first_bad_seq: int | None = None
    reason: str = ""

    @property
    def ok(self) -> bool:
        return self.status == OK


def _payload(seq: int, ts: str, session_id: str, provider: str, mode: str, counts_json: str, action: str) -> str:
    return json.dumps([seq, ts, session_id, provider, mode, counts_json, action], ensure_ascii=True, separators=(",", ":"))


def _hash(prev_hash: str, payload: str) -> str:
    return hashlib.sha256((prev_hash + payload).encode("utf-8")).hexdigest()


def default_path() -> Path:
    return Path.home() / ".veritas_gate" / "ledger.db"


class Ledger:
    """One long-lived WAL connection per Ledger, guarded by a lock.

    synchronous=NORMAL is the documented pairing for WAL: a commit is durable against a process crash and only the very last
    transactions can be lost on a power cut; the hash chain still shows any gap. Other readers (another Ledger on the same
    file, `sqlite3` tools) see every committed row immediately.
    """

    def __init__(self, path: Path | str | None = None) -> None:
        self.path = Path(path) if path else default_path()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = self._open()
        self._finalizer = weakref.finalize(self, self._conn.close)

    def _open(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.path), timeout=5, isolation_level=None, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute(_SCHEMA)
        return conn

    def _connection(self) -> sqlite3.Connection:
        if self._conn is None:
            raise ValueError("the ledger is closed")
        return self._conn

    def close(self) -> None:
        """Close the connection (idempotent). Using the ledger afterwards raises ValueError."""
        with self._lock:
            if self._conn is not None:
                self._finalizer.detach()
                self._conn.close()
                self._conn = None

    def __enter__(self) -> Ledger:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    def append(self, *, session_id: str, provider: str, mode: str, counts: dict[str, int], action: str) -> int:
        """Add one entry and return its sequence number. Only known kinds/modes/actions with integer counts are accepted."""
        if mode not in MODES or action not in ACTIONS:
            raise ValueError("unknown policy mode or action")
        if any(kind not in COUNT_KINDS or not isinstance(n, int) or isinstance(n, bool) or n < 0 for kind, n in counts.items()):
            raise ValueError("entity counts must map known kinds to non-negative integers")
        if not provider.replace("-", "").replace("_", "").isalnum() or not session_id.isalnum():
            raise ValueError("provider/session_id must be plain identifiers")
        counts_json = json.dumps(dict(sorted(counts.items())), separators=(",", ":"))
        ts = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        with self._lock:
            conn = self._connection()
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute("SELECT seq, entry_hash FROM ledger ORDER BY seq DESC LIMIT 1").fetchone()
                seq, prev_hash = (row[0] + 1, row[1]) if row else (1, GENESIS)
                entry_hash = _hash(prev_hash, _payload(seq, ts, session_id, provider, mode, counts_json, action))
                conn.execute(
                    "INSERT INTO ledger (seq, ts, session_id, provider, policy_mode, entity_counts_json, action, prev_hash, entry_hash) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (seq, ts, session_id, provider, mode, counts_json, action, prev_hash, entry_hash),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return seq

    def rows(self) -> list[dict]:
        with self._lock:
            return [dict(r) for r in self._connection().execute("SELECT * FROM ledger ORDER BY seq")]

    def verify_chain(self, expected_head: str | None = None) -> ChainResult:
        prev, count, last_seq = GENESIS, 0, 0
        for row in self.rows():
            payload = _payload(row["seq"], row["ts"], row["session_id"], row["provider"], row["policy_mode"], row["entity_counts_json"], row["action"])
            if row["seq"] != last_seq + 1:
                return ChainResult(TAMPER, count, prev, row["seq"], "sequence gap: a row was removed or re-ordered")
            if row["prev_hash"] != prev:
                return ChainResult(TAMPER, count, prev, row["seq"], "prev_hash does not match the previous entry")
            if row["entry_hash"] != _hash(prev, payload):
                return ChainResult(TAMPER, count, prev, row["seq"], "entry content does not match its hash")
            prev, last_seq, count = row["entry_hash"], row["seq"], count + 1
        if expected_head is not None and expected_head != prev:
            return ChainResult(TAMPER, count, prev, None, "head hash differs from the externally kept anchor (tail removed or rewritten)")
        return ChainResult(OK, count, prev)

    def summary(self) -> dict:
        """Aggregate counts only (per action, provider, day and entity kind)."""
        by_action: dict[str, int] = {}
        by_provider: dict[str, int] = {}
        by_day: dict[str, int] = {}
        entities: dict[str, int] = {}
        rows = self.rows()
        for row in rows:
            by_action[row["action"]] = by_action.get(row["action"], 0) + 1
            by_provider[row["provider"]] = by_provider.get(row["provider"], 0) + 1
            day = row["ts"][:10]
            by_day[day] = by_day.get(day, 0) + 1
            for kind, n in json.loads(row["entity_counts_json"]).items():
                entities[kind] = entities.get(kind, 0) + n
        return {"entries": len(rows), "by_action": by_action, "by_provider": by_provider, "by_day": by_day, "entities": entities}
