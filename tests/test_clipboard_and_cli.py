"""Clipboard airlock (hermetic in-memory backend) and the CLI, including real exit codes through a subprocess."""
from __future__ import annotations

import io
import json
import socket
import sqlite3
import subprocess
import sys
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from veritas_gate.__main__ import main
from veritas_gate.airlock.clipboard_guard import ClipboardGuard
from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.tokenizer import SessionVault

ROOT = Path(__file__).resolve().parents[1]
IBAN = "TR330006100519786457841326"
KEY = "sk-" "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f"
TEXT = f"IBAN {IBAN} anahtar {KEY} tarih 07.12.2026"


class MemoryClipboard:
    """Models Windows clipboard history: every set_text that is not flagged sensitive is also kept in `history`."""

    def __init__(self, text: str | None = None) -> None:
        self.text = text
        self.history: list[str] = [text] if text else []
        self.purges = 0

    def get_text(self) -> str | None:
        return self.text

    def set_text(self, text: str, *, sensitive: bool = False) -> None:
        self.text = text
        if not sensitive:
            self.history.append(text)

    def clear_history(self) -> bool:
        self.history.clear()
        self.purges += 1
        return True


def _run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


# ------------------------------------------------------------------ clipboard airlock
def test_mask_leaves_no_raw_secret_in_clipboard_or_history_and_unmask_restores():
    board = MemoryClipboard(TEXT)
    guard = ClipboardGuard(board)
    result = guard.mask_clipboard()
    assert result.changed and result.counts == {"IBAN": 1, "APIKEY": 1} and result.history_purged
    assert IBAN not in board.text and KEY not in board.text and "07.12.2026" in board.text
    assert all(IBAN not in entry and KEY not in entry for entry in board.history)
    assert board.purges == 1
    board.text = "Cevap: «VG:IBAN:01» hesabına gönder"  # an LLM answer copied back
    restored = guard.unmask_clipboard()
    assert restored.changed and restored.counts == {"IBAN": 1} and board.text == f"Cevap: {IBAN} hesabına gönder"
    assert all(IBAN not in entry for entry in board.history), "restored text must be written as history-excluded"


def test_clean_clipboard_is_never_touched():
    board = MemoryClipboard("Toplantı 07.12.2026 saat 14:30, sürüm 1.1.2")
    guard = ClipboardGuard(board)
    assert not guard.mask_clipboard().changed and board.purges == 0
    assert not guard.unmask_clipboard().changed
    assert MemoryClipboard(None).text is None and not ClipboardGuard(MemoryClipboard(None)).mask_clipboard().changed


def test_watch_step_masks_then_restores_without_flip_flopping():
    board = MemoryClipboard(TEXT)
    guard = ClipboardGuard(board)
    assert guard.step().changed and IBAN not in board.text
    masked = board.text
    for _ in range(3):  # our own output is never re-processed
        assert not guard.step().changed and board.text == masked
    board.text = "kopyalanan cevap «VG:APIKEY:01»"
    assert guard.step().changed and board.text == f"kopyalanan cevap {KEY}"
    assert not guard.step().changed


def test_airlock_events_land_in_the_ledger_as_counts_only(tmp_path):
    ledger = Ledger(tmp_path / "ledger.db")
    board = MemoryClipboard(TEXT)
    guard = ClipboardGuard(board, vault=SessionVault("fpe"), ledger=ledger)
    guard.mask_clipboard()
    guard.unmask_clipboard()  # the masked text is still on the board, so tokens are restored
    actions = [row["action"] for row in ledger.rows()]
    assert actions == ["CLIPBOARD_MASKED", "CLIPBOARD_UNMASKED"] and ledger.verify_chain().ok
    blob = b"".join(p.read_bytes() for p in tmp_path.glob("ledger.db*"))
    assert IBAN.encode() not in blob and KEY.encode() not in blob


# ------------------------------------------------------------------ CLI in-process
def test_sanitize_text_and_json_round_trip():
    code, out, err = _run("sanitize", "--text", f"IBAN {IBAN}", "--json")
    payload = json.loads(out)
    assert code == 0 and IBAN not in out and payload["round_trip_ok"] is True and payload["counts"] == {"IBAN": 1}
    code, out, err = _run("sanitize", "--text", f"IBAN {IBAN}")
    assert code == 0 and "«VG:IBAN:01»" in out and "1 value(s)" in err and IBAN not in out + err


def test_sanitize_file_input(tmp_path):
    source = tmp_path / "in.txt"
    source.write_text(TEXT, encoding="utf-8")
    code, out, _ = _run("sanitize", "--file", str(source), "--token-mode", "fpe")
    assert code == 0 and IBAN not in out and KEY not in out and "07.12.2026" in out


def test_verify_chain_ok_then_tamper_exit_code_2(tmp_path):
    db = tmp_path / "ledger.db"
    ledger = Ledger(db)
    for _ in range(5):
        ledger.append(session_id="s1", provider="openai", mode="AUDIT_ONLY", counts={"IBAN": 1}, action="AUDITED")
    code, out, _ = _run("--ledger", str(db), "verify-chain")
    assert code == 0 and json.loads(out)["status"] == "OK" and json.loads(out)["entries"] == 5
    anchor = json.loads(out)["head_hash"]
    with closing(sqlite3.connect(str(db))) as conn:
        conn.execute("UPDATE ledger SET provider = 'anthropic' WHERE seq = 3")
        conn.commit()
    code, out, _ = _run("--ledger", str(db), "verify-chain")
    assert code == 2 and json.loads(out)["status"] == "TAMPER_DETECTED" and json.loads(out)["first_bad_seq"] == 3
    code, out, _ = _run("--ledger", str(db), "verify-chain", "--anchor", anchor)
    assert code == 2


def test_doctor_passes_on_a_clean_machine(tmp_path):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    code, out, _ = _run("--ledger", str(tmp_path / "ledger.db"), "doctor", "--port", str(port))
    assert code == 0 and "FAIL" not in out
    assert out.count("PASS") >= 5


def test_doctor_fails_when_the_port_is_taken(tmp_path):
    with socket.socket() as holder:
        holder.bind(("127.0.0.1", 0))
        holder.listen()
        code, out, _ = _run("--ledger", str(tmp_path / "ledger.db"), "doctor", "--port", str(holder.getsockname()[1]))
    assert code == 1 and "FAIL  port free" in out


def test_export_report_has_counts_only_and_a_valid_chain(tmp_path):
    db = tmp_path / "ledger.db"
    ledger = Ledger(db)
    ledger.append(session_id="s1", provider="openai", mode="REDACT_FORWARD", counts={"IBAN": 2, "EMAIL": 1}, action="REDACTED")
    ledger.append(session_id="s2", provider="anthropic", mode="BLOCK_ON_LEAK", counts={"APIKEY": 1}, action="BLOCKED")
    target = tmp_path / "out" / "report.json"
    code, _, err = _run("--ledger", str(db), "export-report", "--out", str(target))
    report = json.loads(target.read_text(encoding="utf-8"))
    assert code == 0 and "report written" in err and not target.with_suffix(".json.tmp").exists()
    assert report["chain"]["status"] == "OK" and report["summary"]["entries"] == 2
    assert report["summary"]["entities"] == {"IBAN": 2, "EMAIL": 1, "APIKEY": 1} and "KVKK" in report["data_protection_note"]
    code, out, _ = _run("--ledger", str(db), "export-report")
    assert code == 0 and json.loads(out)["chain"]["entries"] == 2


def test_serve_refuses_a_non_loopback_host():
    with pytest.raises(SystemExit) as raised, redirect_stderr(io.StringIO()):
        _run("serve", "--host", "0.0.0.0")
    assert raised.value.code == 2


# ------------------------------------------------------------------ CLI as a real process
def test_module_entry_point_returns_real_exit_codes(tmp_path):
    db = tmp_path / "ledger.db"
    Ledger(db).append(session_id="s1", provider="openai", mode="AUDIT_ONLY", counts={}, action="ALLOWED")
    base = [sys.executable, "-B", "-m", "veritas_gate", "--ledger", str(db)]
    clean = subprocess.run([*base, "verify-chain"], cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
    assert clean.returncode == 0 and json.loads(clean.stdout)["status"] == "OK"
    with closing(sqlite3.connect(str(db))) as conn:
        conn.execute("UPDATE ledger SET action = 'BLOCKED' WHERE seq = 1")
        conn.commit()
    broken = subprocess.run([*base, "verify-chain"], cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
    assert broken.returncode == 2 and json.loads(broken.stdout)["status"] == "TAMPER_DETECTED"
    version = subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "--version"], cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
    assert version.returncode == 0 and version.stdout.strip() == "3.9.0"
