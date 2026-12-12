"""Desktop control panel: the controller (no Tkinter needed) starts/stops the real local proxy, validates every setting, and builds the A4 report in one call."""
from __future__ import annotations

import ast
import json
import re
import socket
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from veritas_gate import launcher
from veritas_gate.audit import aegis_seal, shadow_report
from veritas_gate.audit.audit_mode import AuditSink, window_summary
from veritas_gate.launcher import LauncherError, VeritasLauncherController

ROOT = Path(__file__).resolve().parents[1]
RAW_EMAIL, RAW_IBAN = "ayse.yilmaz@firma-ornek.com", "TR330006100519786457841326"


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.fixture
def controller(tmp_path):
    made = VeritasLauncherController(tmp_path / "VG", start_timeout=30.0)
    made.save_config("audit-only", "default", "mask", _free_port())
    yield made
    made.stop()


def test_lifecycle_start_status_stop_leaves_no_process_behind(controller):
    assert controller.status() == "STOPPED"
    assert controller.start() == "RUNNING" and controller.status() == "RUNNING"
    port, proc = controller.load_config()["port"], controller._proc
    assert launcher.port_open(port) and controller.cockpit_url() == f"http://127.0.0.1:{port}/"
    assert controller.start() == "RUNNING" and controller._proc is proc  # a second start does not spawn a second proxy
    assert controller.stop() == "STOPPED" and controller.status() == "STOPPED"
    assert proc.poll() is not None and not launcher.port_open(port)


def test_command_is_loopback_only_clean_env_and_shell_false(tmp_path, monkeypatch):
    monkeypatch.setenv("VERITAS_GATE_TOKEN", "must-not-leak")
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-leak")
    seen: dict = {}

    class Dead:
        def poll(self):
            return 0

    def fake_popen(command, **kwargs):
        seen.update(command=command, **kwargs)
        return Dead()

    made = VeritasLauncherController(tmp_path / "VG", popen=fake_popen)
    made.save_config("enforce", "legal-nda", "fpe", _free_port())
    with pytest.raises(LauncherError):
        made.start()
    command = seen["command"]
    assert command[:4] == [sys.executable, "-B", "-m", "veritas_gate"] and command[command.index("--host") + 1] == "127.0.0.1"
    assert command[command.index("--mode") + 1] == "enforce" and command[command.index("--profile") + 1] == "legal-nda" and command[command.index("--redaction-mode") + 1] == "fpe"
    assert seen["shell"] is False and "must-not-leak" not in json.dumps(seen["env"]) and not {"VERITAS_GATE_TOKEN", "OPENAI_API_KEY"} & set(seen["env"])
    assert made.status() == "STOPPED"  # exit code 0 is not an error


def test_start_failures_become_a_clear_error_state_without_a_traceback(tmp_path):
    def broken_popen(*_a, **_k):
        raise FileNotFoundError(2, "no such file")

    made = VeritasLauncherController(tmp_path / "VG", popen=broken_popen)
    with pytest.raises(LauncherError):
        made.start()
    assert made.status() == "ERROR" and made.last_error
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen(1)
        taken = VeritasLauncherController(tmp_path / "VG2")
        taken.save_config("audit-only", "default", "mask", busy.getsockname()[1])
        with pytest.raises(LauncherError, match="already in use"):
            taken.start()


@pytest.mark.parametrize("args", [("block", "default", "mask", 8787), ("audit-only", "no-such", "mask", 8787), ("audit-only", "default", "rot13", 8787), ("audit-only", "default", "mask", 0),
                                  ("audit-only", "default", "mask", 99999), ("audit-only", "default", "mask", "8787")])
def test_invalid_settings_are_refused_and_nothing_is_written(tmp_path, args):
    made = VeritasLauncherController(tmp_path / "VG")
    with pytest.raises(LauncherError):
        made.save_config(*args)
    assert not made.config_path.exists()


def test_valid_settings_are_saved_atomically_and_keep_foreign_keys(tmp_path):
    made = VeritasLauncherController(tmp_path / "VG")
    made.config_path.parent.mkdir(parents=True)
    made.config_path.write_text(json.dumps({"autostart": True, "port": 8787}), encoding="utf-8")
    saved = made.save_config("enforce", "strict-all", "fpe", 9001)
    stored = json.loads(made.config_path.read_text(encoding="utf-8"))
    assert saved == {"mode": "enforce", "profile": "strict-all", "redaction_mode": "fpe", "port": 9001} and stored["autostart"] is True and stored["host"] == "127.0.0.1"
    assert not list(made.config_path.parent.glob("*.tmp"))


def test_a_corrupt_config_falls_back_to_safe_defaults(tmp_path):
    made = VeritasLauncherController(tmp_path / "VG")
    made.config_path.parent.mkdir(parents=True)
    made.config_path.write_text(json.dumps({"mode": "weird", "port": 1}), encoding="utf-8")
    assert made.load_config() == {"mode": "audit-only", "profile": "default", "redaction_mode": "mask", "port": 8787}


def test_only_the_loopback_cockpit_can_be_requested_or_opened(controller):
    opened: list[str] = []
    for host in ("0.0.0.0", "localhost", "example.com", "192.168.1.5", ""):
        with pytest.raises(LauncherError):
            controller.cockpit_url(host)
    for url in ("http://0.0.0.0:8787/", "http://example.com/", "https://127.0.0.1:8787/", "http://127.0.0.1.evil.example/", "http://user:pw@127.0.0.1:8787/", "file:///C:/x", "javascript:alert(1)"):
        with pytest.raises(LauncherError):
            controller.open_cockpit(url, opened.append)
    assert opened == []
    assert controller.open_cockpit(None, opened.append) == controller.cockpit_url() and opened == [controller.cockpit_url()]


def _seed_audit_db(controller) -> None:
    controller.data_dir.mkdir(parents=True, exist_ok=True)
    sink = AuditSink(controller.data_dir / "audit_ledger.db", enterprise_kinds=True)
    for _ in range(2):
        sink.observe({"messages": [{"role": "user", "content": f"musteri {RAW_EMAIL} hesap {RAW_IBAN}"}]}, "excel-copilot", "api.openai.com")
    sink.flush()
    sink.close()


def test_one_call_a4_report_is_sealed_and_holds_no_raw_pii(controller, tmp_path):
    with pytest.raises(LauncherError, match="no audit data"):
        controller.generate_report(tmp_path / "out")
    _seed_audit_db(controller)
    now = datetime.now(UTC)  # one pinned instant for the report window and the expected seal: a second boundary can no longer split them
    out = controller.generate_report(tmp_path / "out" / "nested", now=now)
    assert out.name == "veritas_shadow_risk_report.html" and out.stat().st_size > 0
    page = out.read_text(encoding="utf-8")
    assert RAW_EMAIL not in page and RAW_IBAN not in page and "ayse.yilmaz" not in page
    seals = set(re.findall(r"\b[0-9a-f]{64}\b", page))
    sealed = {**window_summary(controller.data_dir / "audit_ledger.db", 7, now=now), "aegis": shadow_report.aegis_block(aegis_seal.inspect_lock(None))}
    assert shadow_report.seal_of(sealed) in seals
    assert controller.generate_report(tmp_path / "out" / "again").read_text(encoding="utf-8") and len(seals) >= 1
    for bad in (0, 91, True, "7"):
        with pytest.raises(LauncherError):
            controller.generate_report(tmp_path / "out", bad)


def _call_keywords(tree: ast.AST) -> list[tuple[str, object]]:
    return [(kw.arg, getattr(kw.value, "value", None)) for node in ast.walk(tree) if isinstance(node, ast.Call) for kw in node.keywords]


def _imports(tree: ast.AST) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names |= {alias.name.split(".")[0] for alias in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module.split(".")[0])
    return names


def test_pyw_is_valid_python_with_no_shell_true_and_no_network_imports():
    source = (ROOT / "launch_veritas_gate.pyw").read_text(encoding="utf-8")
    tree = ast.parse(source)  # valid syntax
    assert ("shell", True) not in _call_keywords(tree) and "shell=True" not in source
    assert not _imports(tree) & {"socket", "urllib", "http", "requests", "ftplib", "smtplib", "subprocess", "webbrowser", "ssl", "asyncio"}
    assert "from veritas_gate.launcher import main" in source and "print(" not in source and "input(" not in source


def test_launcher_module_never_uses_shell_true_or_bare_except_pass():
    tree = ast.parse(Path(launcher.__file__).read_text(encoding="utf-8"))
    assert ("shell", True) not in _call_keywords(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.ExceptHandler) and len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            pytest.fail("except: pass found")

