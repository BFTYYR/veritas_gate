"""Portable Windows bundle, opt-in autostart script and `doctor --json`. Nothing here writes to the real Startup folder."""
from __future__ import annotations

import importlib.util
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from veritas_gate.audit.ledger import Ledger
from veritas_gate.policy.rules import PolicyRules

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("build_windows_bundle", ROOT / "packaging" / "build_windows_bundle.py")  # "packaging" is also a PyPA package name: load by path
bundle = importlib.util.module_from_spec(_spec)
sys.modules["build_windows_bundle"] = bundle
_spec.loader.exec_module(bundle)
POWERSHELL = shutil.which("powershell") or shutil.which("pwsh")
REAL_STARTUP = Path(os.environ.get("APPDATA", str(Path.home()))) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def _startup_listing() -> list[str]:
    return sorted(p.name for p in REAL_STARTUP.glob("*")) if REAL_STARTUP.is_dir() else []


def _cli(tmp_path: Path, *args: str, cwd: Path = ROOT) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "--ledger", str(tmp_path / "ledger.db"), *args], cwd=cwd, capture_output=True, timeout=60, check=False)


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


# ---- bundle -----------------------------------------------------------------------------------------------
def test_bundle_is_clean_small_complete_and_reproducible(tmp_path):
    before = _startup_listing()
    first = bundle.build(tmp_path / "a.zip")
    second = bundle.build(tmp_path / "b.zip")
    clean, bad, count = bundle.verify_clean(first)
    assert clean and bad == [] and count > 20
    assert first.read_bytes() == second.read_bytes()  # fixed timestamps: same source, same bytes
    assert first.stat().st_size < 1_000_000
    with zipfile.ZipFile(first) as archive:
        names = archive.namelist()
        assert archive.testzip() is None
        assert all(name.startswith(bundle.TOP + "/") for name in names)
        for needle in ("/tests/", "/.git", "__pycache__", ".pyc", ".db", ".pem", ".key", ".env", "/secrets/", "conftest", "test_"):
            assert not [n for n in names if needle in n], needle
        for required in ("veritas_gate/web/index.html", "veritas_gate/web/app.js", "veritas_gate/web/styles.css", "veritas_gate/airlock/file_airlock.py",
                         "run_veritas_gate.cmd", "install_veritas_startup.ps1", "README.md"):
            assert f"{bundle.TOP}/{required}" in names, required
        example = json.loads(archive.read(f"{bundle.TOP}/veritas_policy.example.json"))
    assert PolicyRules.from_dict(example).allowed_upstream_hosts == ("api.openai.com", "api.anthropic.com")
    assert _startup_listing() == before


def test_forbidden_member_detection_catches_each_class_of_leak():
    leaks = ["x/tests/a.py", "x/.git/config", "x/pkg/__pycache__/m.pyc", "x/ledger.db", "x/ledger.db-wal", "x/key.pem", "x/private.key", "x/.env", "x/.env.local", "x/secrets/t.txt"]
    assert bundle.forbidden_members([*leaks, "x/veritas_gate/ok.py", "x/README.md"]) == leaks


def test_extracted_bundle_runs_on_its_own(tmp_path):
    archive = bundle.build(tmp_path / "p.zip")
    target = tmp_path / "unzipped"
    with zipfile.ZipFile(archive) as handle:
        handle.extractall(target)
    home = target / bundle.TOP
    done = _cli(tmp_path, "doctor", "--json", "--port", str(_free_port()), cwd=home)
    report = json.loads(done.stdout)
    assert done.returncode == 0 and report["verdict"] == "PASS" and report["hooks"]["checkout"] is False
    sanitized = subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "sanitize", "--text", "mail ayse.yilmaz@sirket-ornek.com", "--json"], cwd=home, capture_output=True, timeout=60, check=False)
    assert json.loads(sanitized.stdout)["round_trip_ok"] is True


def test_bundle_cli_prints_clean_true(tmp_path):
    done = subprocess.run([sys.executable, "-B", str(ROOT / "packaging" / "build_windows_bundle.py"), "--out", str(tmp_path / "r" / "veritas_gate_win_portable.zip")],
                          cwd=ROOT, capture_output=True, timeout=120, check=False)
    assert done.returncode == 0 and b"CLEAN=True" in done.stdout
    assert (tmp_path / "r" / "veritas_gate_win_portable.zip.sha256").read_text(encoding="ascii").split()[1] == "veritas_gate_win_portable.zip"


# ---- autostart script -------------------------------------------------------------------------------------
def _ps(*args: str) -> subprocess.CompletedProcess:
    assert POWERSHELL, "PowerShell is required to test the installer"
    return subprocess.run([POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(ROOT / "install_veritas_startup.ps1"), *args], capture_output=True, timeout=60, check=False)


def test_installer_script_is_user_level_only():
    text = (ROOT / "install_veritas_startup.ps1").read_text(encoding="utf-8")
    for forbidden in ("HKLM", "RunAs", "-Verb", "CommonStartup", "ProgramData", "schtasks", "Set-ItemProperty", "New-Service", "sc.exe"):
        assert forbidden not in text, forbidden
    assert "[Environment]::GetFolderPath(\"Startup\")" in text and "-Uninstall" in text and "SupportsShouldProcess" in text


def test_installer_creates_and_removes_a_shortcut_in_a_temp_startup_dir(tmp_path):
    before = _startup_listing()
    startup = tmp_path / "Startup"
    common = ("-StartupDir", str(startup), "-PythonW", sys.executable, "-Launcher", str(ROOT / "launch_veritas_gate.pyw"))
    dry = _ps(*common, "-WhatIf")
    assert dry.returncode == 0 and not startup.exists()
    installed = _ps(*common)
    assert installed.returncode == 0, installed.stderr.decode()
    assert (startup / "VERITAS-GATE.lnk").is_file()
    removed = _ps("-Uninstall", "-StartupDir", str(startup))
    assert removed.returncode == 0 and not (startup / "VERITAS-GATE.lnk").exists()
    assert _ps("-Uninstall", "-StartupDir", str(startup)).returncode == 0  # removing twice is harmless
    assert _startup_listing() == before


def test_installer_refuses_a_missing_launcher(tmp_path):
    failed = _ps("-StartupDir", str(tmp_path / "S"), "-PythonW", sys.executable, "-Launcher", str(tmp_path / "nope.pyw"))
    assert failed.returncode != 0 and not (tmp_path / "S" / "VERITAS-GATE.lnk").exists()


# ---- doctor --json ----------------------------------------------------------------------------------------
def test_doctor_json_reports_every_area_on_a_healthy_machine(tmp_path):
    Ledger(tmp_path / "ledger.db").append(session_id="s1", provider="openai", mode="REDACT_FORWARD", counts={"EMAIL": 1}, action="REDACTED")
    done = _cli(tmp_path, "doctor", "--json", "--port", str(_free_port()))
    report = json.loads(done.stdout)
    assert done.returncode == 0 and report["verdict"] == "PASS"
    assert report["sqlite"]["wal"] is True and report["chain"]["ok"] is True and report["chain"]["entries"] == 1
    assert report["port"]["free"] is True and report["policy"]["valid"] is True
    assert {"checkout", "pre_push_hook", "cartridge", "root"} <= set(report["hooks"])
    assert {c["name"] for c in report["checks"]} >= {"sqlite WAL", "ledger chain intact", "port free", "policy valid", "git hook"}


def test_doctor_json_fails_on_a_taken_port_a_bad_policy_and_a_tampered_chain(tmp_path):
    with socket.socket() as holder:
        holder.bind(("127.0.0.1", 0))
        holder.listen(1)
        taken = json.loads(_cli(tmp_path, "doctor", "--json", "--port", str(holder.getsockname()[1])).stdout)
    assert taken["verdict"] == "FAIL" and taken["port"]["free"] is False

    broken = tmp_path / "policy.json"
    broken.write_text(json.dumps({"agent_quotas": {"bot": {"max_requests_per_hour": 1.5}}}), encoding="utf-8")
    done = _cli(tmp_path, "doctor", "--json", "--port", str(_free_port()), "--policy", str(broken))
    assert done.returncode == 1 and json.loads(done.stdout)["policy"]["valid"] is False

    ledger = Ledger(tmp_path / "ledger.db")
    for _ in range(3):
        ledger.append(session_id="s1", provider="openai", mode="REDACT_FORWARD", counts={"EMAIL": 1}, action="REDACTED")
    with sqlite3.connect(tmp_path / "ledger.db") as conn:
        conn.execute("UPDATE ledger SET entity_counts_json = '{\"EMAIL\":9}' WHERE seq = 2")
    tampered = _cli(tmp_path, "doctor", "--json", "--port", str(_free_port()))
    result = json.loads(tampered.stdout)
    assert tampered.returncode == 1 and result["chain"]["ok"] is False and result["verdict"] == "FAIL"


@pytest.mark.parametrize("flag", [[], ["--json"]])
def test_doctor_text_and_json_agree_on_exit_status(tmp_path, flag):
    assert _cli(tmp_path, "doctor", "--port", str(_free_port()), *flag).returncode == 0
