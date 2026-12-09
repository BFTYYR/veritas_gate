"""v3.2: active clipboard watchdog (loop shield, encrypted vault, no raw value in ledger/events) and the reversible setup-env wizard.

Everything is hermetic: an in-memory clipboard, an in-memory environment backend, temp directories. The real Windows registry and the real
clipboard are never touched.
"""
from __future__ import annotations

import io
import json
import time
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from tests.conftest import SECRETS
from veritas_gate import __main__ as cli
from veritas_gate import setup_env
from veritas_gate.airlock import file_airlock, vault_crypto
from veritas_gate.airlock.clipboard_watchdog import ALERT_ONLY, AUDIT_ONLY, AUTO_MASK, RING_SIZE, ClipboardWatchdog
from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.tokenizer import detokenize_text

PASSWORD = "vault-" "test-" "passphrase"  # test-only value, assembled so no secret-shaped literal sits in the file
RAW = f"IBAN {SECRETS['iban']} anahtar {SECRETS['apikey']} telefon {SECRETS['phone']} tarih 07.12.2026"
RAW_VALUES = (SECRETS["iban"], SECRETS["apikey"], SECRETS["phone"])


class MemoryPort:
    """In-memory clipboard that counts how often the watchdog writes to it."""

    def __init__(self, text: str | None = None) -> None:
        self.text = text
        self.writes = 0
        self.purges = 0

    def read_text(self) -> str | None:
        return self.text

    def write_text(self, text: str) -> None:
        self.text = text
        self.writes += 1

    def purge_history(self) -> bool:
        self.purges += 1
        return True


def _dog(tmp_path: Path, port: MemoryPort, mode: str, **extra) -> tuple[ClipboardWatchdog, Ledger]:
    ledger = Ledger(tmp_path / "ledger.db")
    return ClipboardWatchdog(port, mode=mode, ledger=ledger, vault_dir=tmp_path / "vaults", vault_password=PASSWORD, **extra), ledger


# ---------------------------------------------------------------------------------------------- watchdog
def test_auto_mask_masks_once_and_never_loops(tmp_path):
    port = MemoryPort(RAW)
    dog, ledger = _dog(tmp_path, port, AUTO_MASK)
    event = dog.poll_once()
    assert event is not None and event.action == "MASKED" and event.count == 3 and set(event.kinds) == {"IBAN", "APIKEY", "PHONE"}
    assert all(value not in port.text for value in RAW_VALUES) and "«VG:" in port.text and port.purges == 1
    for _ in range(25):  # infinite-loop shield: its own masked output is never processed or wrapped again
        assert dog.poll_once() is None
    assert port.writes == 1 and len(dog.events()) == 1 and port.purges == 1
    assert [row["action"] for row in ledger.rows()] == ["CLIPBOARD_MASKED"]


def test_shield_does_not_block_a_fresh_copy_of_the_same_secret(tmp_path):
    port = MemoryPort(RAW)
    dog, _ = _dog(tmp_path, port, AUTO_MASK)
    assert dog.poll_once() is not None
    port.text = RAW  # the user copies the same raw text again
    assert dog.poll_once() is not None and port.writes == 2
    assert all(value not in port.text for value in RAW_VALUES)


def test_text_that_already_carries_our_tokens_is_left_alone(tmp_path):
    port = MemoryPort(RAW)
    dog, _ = _dog(tmp_path, port, AUTO_MASK)
    masked = (dog.poll_once() and port.text) or ""
    other = MemoryPort("Özet: " + masked)  # a masked answer pasted back from somewhere else
    twin = ClipboardWatchdog(other, mode=AUTO_MASK, vault=dog.vault, vault_dir=tmp_path / "v2", vault_password=PASSWORD)
    assert twin.poll_once() is None and other.writes == 0


def test_encrypted_vault_restores_the_original_and_ledger_has_no_raw_value(tmp_path):
    port = MemoryPort(RAW)
    dog, ledger = _dog(tmp_path, port, AUTO_MASK)
    event = dog.poll_once()
    assert event is not None and event.vault_saved
    stored = next((tmp_path / "vaults").glob("*.json"))
    envelope = json.loads(stored.read_text(encoding="utf-8"))
    assert envelope["scheme"] == vault_crypto.default_scheme()  # DPAPI on Windows, password scheme elsewhere
    assert all(value not in stored.read_text(encoding="utf-8") for value in RAW_VALUES)
    vault, _ = file_airlock.load_vault(event.session_id, tmp_path / "vaults", password=PASSWORD)
    assert detokenize_text(port.text, vault) == RAW
    assert all(value not in json.dumps(ledger.rows(), default=str) for value in RAW_VALUES)
    assert all(value not in json.dumps([e.as_dict() for e in dog.events()]) for value in RAW_VALUES)


def test_password_scheme_vault_round_trip(tmp_path):
    port = MemoryPort(RAW)
    dog, _ = _dog(tmp_path, port, AUTO_MASK, vault_scheme=vault_crypto.SCHEME_PBKDF2)
    event = dog.poll_once()
    assert event is not None and event.vault_saved
    vault, _ = file_airlock.load_vault(event.session_id, tmp_path / "vaults", password=PASSWORD)
    assert detokenize_text(port.text, vault) == RAW
    with pytest.raises(vault_crypto.VaultError):  # a wrong password must not open it
        file_airlock.load_vault(event.session_id, tmp_path / "vaults", password="wrong")


def test_a_vault_that_cannot_be_saved_never_leaves_the_clipboard_unmasked(tmp_path):
    port = MemoryPort(RAW)
    dog = ClipboardWatchdog(port, mode=AUTO_MASK, vault_dir=tmp_path / "vaults", vault_scheme=vault_crypto.SCHEME_PBKDF2)  # no password
    event = dog.poll_once()
    assert event is not None and not event.vault_saved and dog.last_error is not None
    assert all(value not in port.text for value in RAW_VALUES)


def test_audit_only_never_changes_the_clipboard(tmp_path):
    port = MemoryPort(RAW)
    dog, ledger = _dog(tmp_path, port, AUDIT_ONLY)
    assert dog.poll_once() is not None and all(dog.poll_once() is None for _ in range(5))
    assert port.text == RAW and port.writes == 0 and port.purges == 0
    rows = ledger.rows()
    assert [row["action"] for row in rows] == ["AUDITED"] and rows[0]["policy_mode"] == "AUDIT_ONLY"
    assert not (tmp_path / "vaults").exists()


def test_alert_only_records_an_event_but_no_ledger_row_and_no_write(tmp_path):
    port = MemoryPort(RAW)
    dog, ledger = _dog(tmp_path, port, ALERT_ONLY)
    event = dog.poll_once()
    assert event is not None and event.action == "ALERTED" and port.text == RAW and port.writes == 0 and ledger.rows() == []


def test_clean_text_is_ignored(tmp_path):
    port = MemoryPort("Toplantı 07.12.2026, tutar 12.500 TL, sürüm 1.1.2")
    dog, ledger = _dog(tmp_path, port, AUTO_MASK)
    assert dog.poll_once() is None and port.writes == 0 and ledger.rows() == []


def test_event_ring_keeps_the_last_50_and_no_raw_value(tmp_path):
    port = MemoryPort()
    dog, _ = _dog(tmp_path, port, ALERT_ONLY)
    for index in range(RING_SIZE + 10):
        port.text = f"IBAN {SECRETS['iban']} not {index}"
        assert dog.poll_once() is not None
    status = dog.status()
    assert len(dog.events()) == RING_SIZE and status["events_total"] == RING_SIZE + 10 and len(status["recent"]) == 10
    assert SECRETS["iban"] not in json.dumps(status)
    assert set(status["recent"][0]) == {"at", "kinds", "count", "action", "session_id", "vault_saved"}


def test_start_and_stop_run_a_real_background_loop(tmp_path):
    port = MemoryPort()
    dog, _ = _dog(tmp_path, port, AUTO_MASK, interval_ms=50)
    dog.start()
    assert dog.running
    port.text = RAW
    deadline = time.monotonic() + 5
    while dog.status()["events_total"] == 0 and time.monotonic() < deadline:
        time.sleep(0.05)
    dog.stop()
    assert not dog.running and dog.status()["events_total"] == 1 and port.writes == 1
    assert all(value not in port.text for value in RAW_VALUES)


def test_invalid_mode_and_interval_are_refused(tmp_path):
    with pytest.raises(ValueError) as bad_mode:
        ClipboardWatchdog(MemoryPort(), mode="NOPE")
    with pytest.raises(ValueError) as bad_interval:
        ClipboardWatchdog(MemoryPort(), interval_ms=10)
    assert "mode must be one of" in str(bad_mode.value) and "at least 50" in str(bad_interval.value)


# ---------------------------------------------------------------------------------------------- cockpit API
def test_cockpit_watch_endpoints_toggle_and_report_counts_only(make_proxy, tmp_path):
    proxy = make_proxy()
    port = MemoryPort()
    proxy.app.watch_port_factory = lambda: port
    proxy.app.watch_vault_dir = tmp_path / "vaults"
    status, _, body = proxy.request("GET", "/api/clipboard-watch/status")
    assert status == 200 and json.loads(body)["enabled"] is False
    assert proxy.request("POST", "/api/clipboard-watch/toggle", {"mode": "NOPE", "enabled": True})[0] == 400
    assert proxy.request("POST", "/api/clipboard-watch/toggle", {"mode": "AUDIT_ONLY", "enabled": "yes"})[0] == 400
    status, _, body = proxy.request("POST", "/api/clipboard-watch/toggle", {"mode": "AUDIT_ONLY", "enabled": True})
    assert status == 200 and json.loads(body)["enabled"] is True
    try:
        port.text = RAW
        deadline = time.monotonic() + 5
        while json.loads(proxy.request("GET", "/api/clipboard-watch/status")[2])["events_total"] == 0 and time.monotonic() < deadline:
            time.sleep(0.1)
        _, _, body = proxy.request("GET", "/api/clipboard-watch/status")
        assert json.loads(body)["events_total"] == 1 and all(value not in body.decode("utf-8") for value in RAW_VALUES)
        assert port.text == RAW  # audit mode leaves the clipboard alone
    finally:
        _, _, body = proxy.request("POST", "/api/clipboard-watch/toggle", {"mode": "AUDIT_ONLY", "enabled": False})
    assert json.loads(body)["enabled"] is False


def test_cockpit_toggle_reports_503_when_no_clipboard_exists(make_proxy):
    proxy = make_proxy()

    def no_clipboard():
        raise OSError("no clipboard here")

    proxy.app.watch_port_factory = no_clipboard
    status, _, body = proxy.request("POST", "/api/clipboard-watch/toggle", {"mode": "AUTO_MASK", "enabled": True})
    assert status == 503 and json.loads(body)["error"]["type"] == "clipboard_unavailable"


# ---------------------------------------------------------------------------------------------- CLI
def _run(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = cli.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def test_clipboard_watch_cli_once_masks_and_reports_no_raw_value(tmp_path, monkeypatch):
    port = MemoryPort(RAW)
    monkeypatch.setattr(cli, "_clipboard_port", lambda: port)
    monkeypatch.setenv(cli.PASSWORD_ENV, PASSWORD)
    code, out, _ = _run("--ledger", str(tmp_path / "l.db"), "clipboard-watch", "--mode", "auto-mask", "--once", "--vault-dir", str(tmp_path / "v"))
    assert code == 0 and json.loads(out)["event"]["action"] == "MASKED"
    assert all(value not in out and value not in port.text for value in RAW_VALUES)


# ---------------------------------------------------------------------------------------------- setup-env
KEY_NAME = "OPENAI_API_KEY"
KEY_VALUE = "not-a-real-" "key-value"


class FakeEnv:
    """In-memory HKCU\\Environment that records every name it is asked about."""

    def __init__(self, initial: dict[str, setup_env.EnvValue] | None = None) -> None:
        self.store = dict(initial or {})
        self.touched: list[tuple[str, str]] = []
        self.notified = 0

    def get(self, name):
        self.touched.append(("get", name))
        return self.store.get(name)

    def set(self, name, value):
        self.touched.append(("set", name))
        self.store[name] = value

    def delete(self, name):
        self.touched.append(("delete", name))
        self.store.pop(name, None)

    def notify(self):
        self.notified += 1


def _env(monkeypatch, backend: FakeEnv) -> None:
    monkeypatch.setattr(cli, "_env_backend", lambda: backend)


def test_setup_env_defaults_to_a_dry_run_and_writes_nothing(tmp_path, monkeypatch):
    backend = FakeEnv({KEY_NAME: setup_env.EnvValue(KEY_VALUE)})
    _env(monkeypatch, backend)
    backup = tmp_path / "backup.json"
    code, out, _ = _run("setup-env", "--backup-path", str(backup), "--json")
    plan = json.loads(out)
    assert code == 0 and plan["dry_run"] is True and [s["do"] for s in plan["steps"]] == ["set", "set"]
    assert not backup.exists() and not any(op in ("set", "delete") for op, _ in backend.touched) and backend.notified == 0
    code, text, _ = _run("setup-env", "--backup-path", str(backup))
    assert code == 0 and "DRY RUN" in text and not backup.exists()


def test_apply_then_revert_is_an_exact_round_trip_and_never_touches_other_variables(tmp_path, monkeypatch):
    original = setup_env.EnvValue("https://old.example/v1", 2)  # REG_EXPAND_SZ: the value type must survive the round trip
    backend = FakeEnv({KEY_NAME: setup_env.EnvValue(KEY_VALUE), "OPENAI_BASE_URL": original})
    _env(monkeypatch, backend)
    backup = tmp_path / "backup.json"
    assert _run("setup-env", "--apply", "--backup-path", str(backup))[0] == 0
    assert backend.store["OPENAI_BASE_URL"].value == setup_env.TARGETS["OPENAI_BASE_URL"] and backend.store["OPENAI_BASE_URL"].kind == 2
    assert backend.store["ANTHROPIC_BASE_URL"].value == setup_env.TARGETS["ANTHROPIC_BASE_URL"]
    saved = json.loads(backup.read_text(encoding="utf-8"))
    assert saved["keys"]["OPENAI_BASE_URL"] == {"value": "https://old.example/v1", "kind": 2} and saved["keys"]["ANTHROPIC_BASE_URL"] is None
    assert KEY_VALUE not in backup.read_text(encoding="utf-8")
    assert _run("setup-env", "--revert", "--backup-path", str(backup))[0] == 0
    assert backend.store["OPENAI_BASE_URL"] == original and "ANTHROPIC_BASE_URL" not in backend.store
    assert backend.store[KEY_NAME].value == KEY_VALUE and not backup.exists()
    assert {name for _, name in backend.touched} == set(setup_env.TARGETS)  # the API key was never even read


def test_a_second_apply_keeps_the_original_backup(tmp_path, monkeypatch):
    backend = FakeEnv({"ANTHROPIC_BASE_URL": setup_env.EnvValue("https://proxy.example")})
    _env(monkeypatch, backend)
    backup = tmp_path / "backup.json"
    assert _run("setup-env", "--apply", "--backup-path", str(backup))[0] == 0
    assert _run("setup-env", "--apply", "--backup-path", str(backup))[0] == 0
    assert _run("setup-env", "--revert", "--backup-path", str(backup))[0] == 0
    assert backend.store["ANTHROPIC_BASE_URL"].value == "https://proxy.example" and "OPENAI_BASE_URL" not in backend.store


def test_apply_refuses_when_a_variable_changed_since_the_backup(tmp_path, monkeypatch):
    backend = FakeEnv()
    _env(monkeypatch, backend)
    backup = tmp_path / "backup.json"
    assert _run("setup-env", "--apply", "--backup-path", str(backup))[0] == 0
    backend.store["OPENAI_BASE_URL"] = setup_env.EnvValue("https://changed.example")
    code, _, err = _run("setup-env", "--apply", "--backup-path", str(backup))
    assert code == 1 and "changed since the backup" in err and backend.store["OPENAI_BASE_URL"].value == "https://changed.example"


def test_revert_without_a_backup_is_refused(tmp_path, monkeypatch):
    backend = FakeEnv({"OPENAI_BASE_URL": setup_env.EnvValue("https://keep.example")})
    _env(monkeypatch, backend)
    code, _, err = _run("setup-env", "--revert", "--backup-path", str(tmp_path / "none.json"))
    assert code == 1 and "no backup" in err and backend.store["OPENAI_BASE_URL"].value == "https://keep.example"


def test_apply_and_revert_cannot_be_combined(tmp_path):
    with pytest.raises(SystemExit) as refused:
        _run("setup-env", "--apply", "--revert", "--backup-path", str(tmp_path / "b.json"))
    assert refused.value.code == 2 and not (tmp_path / "b.json").exists()
