"""The ledger is a hash chain: any edit, deletion or re-ordering is detected, and no raw value is ever stored."""
from __future__ import annotations

import shutil
import sqlite3
import threading
from contextlib import closing

import pytest

from veritas_gate.audit.ledger import GENESIS, OK, TAMPER, Ledger
from veritas_gate.engine.tokenizer import SessionVault, tokenize_text

IBAN = "TR330006100519786457841326"
KEY = "sk-" "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f"


def _filled(path, count: int = 20) -> Ledger:
    ledger = Ledger(path)
    for index in range(count):
        vault = SessionVault()
        counts = tokenize_text(f"IBAN {IBAN} key {KEY}", vault).counts if index % 2 == 0 else {}
        ledger.append(session_id=vault.session_id, provider="openai" if index % 3 else "anthropic", mode="REDACT_FORWARD",
                      counts=counts, action="REDACTED" if counts else "ALLOWED")
    return ledger


def _sql(ledger: Ledger, statement: str, params: tuple = ()) -> None:
    with closing(sqlite3.connect(str(ledger.path))) as conn:
        conn.execute(statement, params)
        conn.commit()


def test_twenty_events_verify_ok_then_one_edited_row_is_tamper(tmp_path):
    ledger = _filled(tmp_path / "ledger.db")
    clean = ledger.verify_chain()
    assert clean.status == OK and clean.entries == 20 and clean.head_hash != GENESIS
    _sql(ledger, "UPDATE ledger SET entity_counts_json = ? WHERE seq = 11", ('{"IBAN":0}',))
    broken = ledger.verify_chain()
    assert broken.status == TAMPER == "TAMPER_DETECTED" and broken.first_bad_seq == 11 and "hash" in broken.reason


@pytest.mark.parametrize("statement,params,expected_seq", [
    ("UPDATE ledger SET action = 'ALLOWED' WHERE seq = 5", (), 5),
    ("UPDATE ledger SET provider = 'anthropic' WHERE seq = 2", (), 2),
    ("UPDATE ledger SET ts = '2020-01-01T00:00:00.000000Z' WHERE seq = 20", (), 20),
    ("UPDATE ledger SET prev_hash = ? WHERE seq = 7", ("f" * 64,), 7),
    ("DELETE FROM ledger WHERE seq = 9", (), 10),  # a hole shows up at the next row
    ("UPDATE ledger SET seq = 99 WHERE seq = 3", (), 4),
])
def test_every_kind_of_edit_is_detected(tmp_path, statement, params, expected_seq):
    ledger = _filled(tmp_path / "ledger.db")
    _sql(ledger, statement, params)
    result = ledger.verify_chain()
    assert result.status == TAMPER and result.first_bad_seq == expected_seq


def test_rewriting_a_row_and_its_own_hash_still_breaks_the_next_link(tmp_path):
    ledger = _filled(tmp_path / "ledger.db")
    row = ledger.rows()[6]
    import hashlib
    import json

    forged_counts = "{}"
    payload = json.dumps([row["seq"], row["ts"], row["session_id"], row["provider"], row["policy_mode"], forged_counts, row["action"]], ensure_ascii=True, separators=(",", ":"))
    forged_hash = hashlib.sha256((row["prev_hash"] + payload).encode()).hexdigest()
    _sql(ledger, "UPDATE ledger SET entity_counts_json = ?, entry_hash = ? WHERE seq = ?", (forged_counts, forged_hash, row["seq"]))
    result = ledger.verify_chain()
    assert result.status == TAMPER and result.first_bad_seq == row["seq"] + 1


def test_deleting_the_tail_is_caught_by_an_external_anchor(tmp_path):
    ledger = _filled(tmp_path / "ledger.db")
    anchor = ledger.verify_chain().head_hash
    assert ledger.verify_chain(anchor).ok
    _sql(ledger, "DELETE FROM ledger WHERE seq > 15")
    assert ledger.verify_chain().ok  # the chain alone cannot see a removed tail ...
    assert ledger.verify_chain(anchor).status == TAMPER  # ... the anchor kept elsewhere can


def test_database_holds_no_raw_secret_even_in_the_wal(tmp_path):
    ledger = _filled(tmp_path / "ledger.db")
    with closing(sqlite3.connect(str(ledger.path))) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] in (0, 5000)
    blob = b"".join(p.read_bytes() for p in tmp_path.glob("ledger.db*"))
    for secret in (IBAN, KEY, "Ab3dE5gH7j", "TR3300061005"):
        assert secret.encode() not in blob
    columns = {row[1] for row in sqlite3.connect(str(ledger.path)).execute("PRAGMA table_info(ledger)")}
    assert columns == {"seq", "ts", "session_id", "provider", "policy_mode", "entity_counts_json", "action", "prev_hash", "entry_hash"}


@pytest.mark.parametrize("kwargs", [
    {"counts": {"IBAN": IBAN}},
    {"counts": {"SECRET_KIND": 1}},
    {"counts": {"IBAN": -1}},
    {"counts": {"IBAN": True}},
    {"mode": "YOLO"},
    {"action": "LEAKED"},
    {"provider": "openai; DROP TABLE ledger"},
    {"session_id": "abc def"},
])
def test_append_refuses_anything_that_could_carry_a_raw_value(tmp_path, kwargs):
    ledger = Ledger(tmp_path / "ledger.db")
    arguments = {"session_id": "abc123", "provider": "openai", "mode": "AUDIT_ONLY", "counts": {}, "action": "ALLOWED", **kwargs}
    with pytest.raises(ValueError):
        ledger.append(**arguments)
    assert ledger.rows() == []


def test_concurrent_writers_keep_one_unbroken_chain(tmp_path):
    ledger = Ledger(tmp_path / "ledger.db")

    def worker(tag: str) -> None:
        for _ in range(15):
            ledger.append(session_id=tag, provider="openai", mode="AUDIT_ONLY", counts={"EMAIL": 1}, action="AUDITED")

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    result = ledger.verify_chain()
    assert result.ok and result.entries == 60
    assert [row["seq"] for row in ledger.rows()] == list(range(1, 61))


def test_summary_counts_only_and_copy_of_db_still_verifies(tmp_path):
    ledger = _filled(tmp_path / "ledger.db")
    summary = ledger.summary()
    assert summary["entries"] == 20 and summary["entities"] == {"IBAN": 10, "APIKEY": 10}
    assert sum(summary["by_action"].values()) == 20
    shutil.copy(ledger.path, tmp_path / "copy.db")
    assert Ledger(tmp_path / "copy.db").verify_chain().ok
