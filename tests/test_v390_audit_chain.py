"""v3.9.0: the tamper-evident hash chain over fleet.db (seq / prev_hash / entry_hash), its verify-chain CLI and its place in the sealed A4 report."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime

import pytest

from veritas_gate.__main__ import main
from veritas_gate.audit import chain
from veritas_gate.audit.aegis_seal import STATUSES
from veritas_gate.collector import fleet_report, schema
from veritas_gate.collector.store import FleetStore, seal_of

ENTITIES = sorted(schema.ENTITY_TYPES)
PROFILE = min(schema.PROFILES)
SEVERITY = min(schema.SEVERITIES)
AEGIS = min(STATUSES)

LEGACY_SCHEMA = """
CREATE TABLE fleet_endpoints (endpoint_id TEXT PRIMARY KEY, department TEXT NOT NULL, profile TEXT NOT NULL, aegis_status TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE fleet_events (id INTEGER PRIMARY KEY AUTOINCREMENT, endpoint_id TEXT NOT NULL, department TEXT NOT NULL, profile TEXT NOT NULL,
    app_name TEXT NOT NULL, target_host TEXT NOT NULL, entity_type TEXT NOT NULL, count INTEGER NOT NULL, fingerprint_8 TEXT NOT NULL, severity TEXT NOT NULL,
    ts_utc TEXT NOT NULL, aegis_status TEXT NOT NULL, UNIQUE (endpoint_id, ts_utc, app_name, target_host, entity_type, fingerprint_8));
"""


def event(i: int, endpoint: str = "pc-01") -> tuple:
    return (endpoint, "finans", PROFILE, "chatgpt", "api.openai.com", ENTITIES[i % len(ENTITIES)], 1 + i, f"{i:08x}", SEVERITY, f"2026-12-01T10:{i // 60:02d}:{i % 60:02d}Z", AEGIS)


@pytest.fixture
def fleet(tmp_path):
    path = tmp_path / "fleet.db"
    store = FleetStore(path)
    assert store.ingest([event(i) for i in range(3)]) == (3, 0)
    assert store.ingest([event(i) for i in range(2, 6)]) == (3, 1)     # one duplicate: ignored, never chained
    assert store.ingest([event(0, "pc-02"), event(1, "pc-02")]) == (2, 0)
    return path


def _edit(path, sql: str, *params) -> None:
    with closing(sqlite3.connect(str(path), isolation_level=None)) as conn:
        conn.execute(sql, params)


def test_event_fields_are_the_collector_schema_fields():
    assert chain.EVENT_FIELDS == schema.FIELDS


def test_a_multi_event_ingest_is_one_valid_chain_from_genesis(fleet):
    result = chain.verify(fleet)
    assert (result.status, result.count) == ("CHAIN_VALID", 8) and result.ok
    assert re.fullmatch(r"[0-9a-f]{64}", result.tip_hash) and result.tip_hash != chain.GENESIS
    with closing(sqlite3.connect(str(fleet))) as conn:
        rows = conn.execute("SELECT seq, prev_hash, entry_hash FROM fleet_events ORDER BY id").fetchall()
        assert [r[0] for r in rows] == list(range(1, 9))
        assert rows[0][1] == "0" * 64 and all(rows[i][1] == rows[i - 1][2] for i in range(1, 8))
        first = conn.execute("SELECT " + ", ".join(chain.EVENT_FIELDS) + " FROM fleet_events WHERE seq = 1").fetchone()
        expected = hashlib.sha256(("0" * 64 + json.dumps({"seq": 1, **dict(zip(schema.FIELDS, first, strict=True))}, sort_keys=True, ensure_ascii=True, separators=(",", ":"))).encode()).hexdigest()
        assert rows[0][2] == expected                                  # entry_hash = SHA256(prev_hash + canonical_event_json)
    assert chain.verify(fleet, anchor=result.tip_hash).ok


def test_changing_one_byte_of_one_row_is_tampered_at_that_exact_seq(fleet):
    _edit(fleet, "UPDATE fleet_events SET count = count + 1 WHERE seq = 4")
    result = chain.verify(fleet)
    assert (result.status, result.first_bad_seq, result.count) == ("CHAIN_TAMPERED", 4, 3)
    assert "edited" in result.reason


def test_changing_a_single_character_of_a_text_field_is_caught_too(fleet):
    _edit(fleet, "UPDATE fleet_events SET app_name = 'chatgpt2' WHERE seq = 7")
    assert (chain.verify(fleet).status, chain.verify(fleet).first_bad_seq) == ("CHAIN_TAMPERED", 7)


def test_deleting_a_middle_row_is_tampered_at_the_missing_seq(fleet):
    _edit(fleet, "DELETE FROM fleet_events WHERE seq = 5")
    result = chain.verify(fleet)
    assert (result.status, result.first_bad_seq, result.count) == ("CHAIN_TAMPERED", 5, 4)


def test_an_inserted_row_and_a_forged_row_are_both_tampered(fleet):
    _edit(fleet, "INSERT INTO fleet_events (endpoint_id, department, profile, app_name, target_host, entity_type, count, fingerprint_8, severity, ts_utc, aegis_status) "
                 "VALUES ('evil', 'x', ?, 'a', 'h', ?, 1, 'deadbeef', ?, '2026-12-02T00:00:00Z', ?)", PROFILE, ENTITIES[0], SEVERITY, AEGIS)
    result = chain.verify(fleet)
    assert (result.status, result.first_bad_seq, result.count) == ("CHAIN_TAMPERED", 9, 8)
    assert result.first_bad_id is not None


def test_a_deleted_tail_is_only_visible_against_an_anchor(fleet):
    tip = chain.verify(fleet).tip_hash
    _edit(fleet, "DELETE FROM fleet_events WHERE seq = 8")
    assert chain.verify(fleet).ok                                      # honest limit: a chain alone cannot see a removed tail
    result = chain.verify(fleet, anchor=tip)
    assert (result.status, result.count) == ("CHAIN_TAMPERED", 7) and "anchor" in result.reason


def test_a_pre_chain_database_upgrades_without_losing_data(tmp_path):
    path = tmp_path / "old_fleet.db"
    with closing(sqlite3.connect(str(path), isolation_level=None)) as conn:
        conn.executescript(LEGACY_SCHEMA)
        for i in range(5):
            conn.execute("INSERT INTO fleet_events (endpoint_id, department, profile, app_name, target_host, entity_type, count, fingerprint_8, severity, ts_utc, aegis_status) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", event(i))
        conn.execute("INSERT INTO fleet_endpoints VALUES ('pc-01', 'finans', ?, ?, '2026-12-01T10:00:00Z', '2026-12-01T10:00:04Z')", (PROFILE, AEGIS))
    before = path.read_bytes()
    legacy = chain.verify(path)
    assert (legacy.status, legacy.count) == ("CHAIN_UNINITIALIZED", 0)
    assert path.read_bytes() == before                                 # verification is read-only: the old file is untouched
    with closing(sqlite3.connect(str(path))) as conn:
        old_rows = conn.execute("SELECT " + ", ".join(chain.EVENT_FIELDS) + " FROM fleet_events ORDER BY id").fetchall()
    store = FleetStore(path)                                           # the upgrade
    upgraded = chain.verify(path)
    assert (upgraded.status, upgraded.count) == ("CHAIN_VALID", 5)
    with closing(sqlite3.connect(str(path))) as conn:
        assert conn.execute("SELECT " + ", ".join(chain.EVENT_FIELDS) + " FROM fleet_events ORDER BY id").fetchall() == old_rows
        assert conn.execute("SELECT COUNT(*) FROM fleet_endpoints").fetchone()[0] == 1
    assert store.ingest([event(10)]) == (1, 0)                         # new events extend the upgraded chain
    assert (chain.verify(path).status, chain.verify(path).count) == ("CHAIN_VALID", 6)
    FleetStore(path)                                                   # opening again is a no-op
    assert chain.verify(path).tip_hash == chain.verify(path).tip_hash and chain.verify(path).count == 6


def test_verify_chain_cli_reports_valid_and_tampered_with_exit_codes(fleet, capsys):
    assert main(["verify-chain", "--db", str(fleet), "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["status"] == "CHAIN_VALID" and document["count"] == 8 and len(document["tip_hash"]) == 64
    assert main(["verify-chain", "--db", str(fleet)]) == 0
    assert "CHAIN_VALID · 8 entries · tip " in capsys.readouterr().out
    _edit(fleet, "UPDATE fleet_events SET count = 99 WHERE seq = 2")
    assert main(["verify-chain", "--db", str(fleet), "--json"]) == 2
    bad = json.loads(capsys.readouterr().out)
    assert (bad["status"], bad["first_bad_seq"]) == ("CHAIN_TAMPERED", 2)
    assert main(["verify-chain", "--db", str(fleet)]) == 2
    printed = capsys.readouterr().out
    assert "CHAIN_TAMPERED" in printed and "at seq 2" in printed


def test_verify_chain_cli_refuses_missing_and_foreign_databases(tmp_path, capsys):
    assert main(["verify-chain", "--db", str(tmp_path / "yok.db")]) == 1
    other = tmp_path / "other.db"
    with closing(sqlite3.connect(str(other), isolation_level=None)) as conn:
        conn.execute("CREATE TABLE x (a INTEGER)")
    assert main(["verify-chain", "--db", str(other)]) == 1
    assert "Traceback" not in capsys.readouterr().err


def test_the_sealed_a4_report_carries_the_chain_status_and_the_seal_covers_it(fleet, tmp_path):
    when = datetime(2026, 12, 14, 9, 0, tzinfo=UTC)
    out, seal, summary = fleet_report.build(fleet, tmp_path / "ok.html", when)
    page = out.read_text(encoding="utf-8")
    tip16 = chain.verify(fleet).tip_hash[:16]
    assert summary["chain"] == {"status": "CHAIN_VALID", "count": 8, "tip16": tip16}
    assert "CHAIN_VALID" in page and tip16 in page and seal in page and seal == seal_of(summary)
    assert seal_of({**summary, "chain": {**summary["chain"], "status": "CHAIN_TAMPERED"}}) != seal      # the status is inside the integrity seal
    _edit(fleet, "UPDATE fleet_events SET count = count + 5 WHERE seq = 3")
    bad_out, bad_seal, bad_summary = fleet_report.build(fleet, tmp_path / "bad.html", when)
    bad_page = bad_out.read_text(encoding="utf-8")
    assert bad_summary["chain"]["status"] == "CHAIN_TAMPERED" and "CHAIN_TAMPERED" in bad_page and "UYARI" in bad_page
    assert bad_seal != seal


def test_a_report_for_an_empty_database_is_a_valid_empty_chain(tmp_path):
    path = tmp_path / "empty.db"
    FleetStore(path)
    _out, _seal, summary = fleet_report.build(path, tmp_path / "e.html")
    assert summary["chain"] == {"status": "CHAIN_VALID", "count": 0, "tip16": "0" * 16}
