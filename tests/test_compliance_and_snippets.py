"""Audit-evidence report, connection snippets and the single-instance desktop launcher."""
from __future__ import annotations

import io
import json
import os
import socket
import sqlite3
import subprocess
import sys
from contextlib import closing, redirect_stderr, redirect_stdout
from pathlib import Path

import pytest

from veritas_gate import launcher, snippets
from veritas_gate.__main__ import main
from veritas_gate.audit import compliance_report
from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.tokenizer import SessionVault, tokenize_text

ROOT = Path(__file__).resolve().parents[1]
IBAN = "TR330006100519786457841326"
KEY = "sk" + "-proj-" + "Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f"


def _filled(path: Path) -> Ledger:
    ledger = Ledger(path)
    vault = SessionVault()
    counts = tokenize_text(f"IBAN {IBAN} key {KEY}", vault).counts
    ledger.append(session_id=vault.session_id, provider="openai", mode="REDACT_FORWARD", counts=counts, action="REDACTED")
    ledger.append(session_id=vault.session_id, provider="anthropic", mode="BLOCK_ON_LEAK", counts={"APIKEY": 1}, action="BLOCKED")
    ledger.append(session_id="mcp1", provider="mcp_files__store__c2s", mode="REDACT_FORWARD", counts={"IBAN": 2, "PHONE": 1}, action="REDACTED")
    ledger.append(session_id="mcp1", provider="mcp_files__store__s2c", mode="REDACT_FORWARD", counts={"IDPI": 3}, action="REDACTED")
    ledger.append(session_id="mcp1", provider="mcp_files__fetch__s2c", mode="BLOCK_ON_LEAK", counts={"IDPI": 2}, action="BLOCKED")
    ledger.append(session_id="mcp1", provider="mcp_files__fetch__c2s", mode="BLOCK_ON_LEAK", counts={"IBAN": 1}, action="BLOCKED")
    return ledger


def _cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


# ------------------------------------------------------------------ report
def test_report_numbers_are_exact_and_the_chain_is_verified(tmp_path):
    report = compliance_report.build_report(_filled(tmp_path / "ledger.db"), latency={"p50": 1.2, "p95": 3.4, "samples": 50})
    assert report["chain"]["verdict"] == "VERIFIED" and report["chain"]["status"] == "OK" and report["chain"]["entries"] == 6
    totals = report["audit"]["totals"]
    assert totals == {"llm_requests": 2, "mcp_calls": 2, "mcp_blocked": 2, "idpi_detected": 5, "idpi_blocked": 2, "blocked": 3,
                      "tool_poisoning": 0, "rug_pulls": 0, "exfil_beacons": 0}
    assert report["audit"]["categories"]["IBAN"] == {"blocked": 1, "masked": 3, "observed": 0}
    assert report["audit"]["categories"]["APIKEY"] == {"blocked": 1, "masked": 1, "observed": 0} and "IDPI" not in report["audit"]["categories"]
    assert report["audit"]["mcp_servers"] == {"files": 2}
    assert report["latency_ms"] == {"p50": 1.2, "p95": 3.4, "samples": 50}
    assert report["period"]["entries"] == 6 and report["period"]["from"] <= report["period"]["to"]
    assert {m["article"].split()[0] for m in report["framework_mapping"]} == {"KVKK", "GDPR", "ISO/IEC"}


def test_percentile_is_nearest_rank():
    assert compliance_report.percentile([], 50) is None
    assert compliance_report.percentile([5.0], 95) == 5.0
    values = [float(n) for n in range(1, 101)]
    assert compliance_report.percentile(values, 50) == 50.0 and compliance_report.percentile(values, 95) == 95.0 and compliance_report.percentile(values, 100) == 100.0


def test_html_and_json_reports_hold_no_secret_and_no_external_resource(tmp_path):
    db = tmp_path / "ledger.db"
    _filled(db)
    for fmt in ("html", "json"):
        target = tmp_path / f"report.{fmt}"
        code, _, err = _cli("--ledger", str(db), "export-report", "--format", fmt, "--out", str(target))
        text = target.read_text(encoding="utf-8")
        assert code == 0 and "report written" in err
        for value in (IBAN, KEY, "Ab3dE5gH7j", "TR3300061005"):
            assert value not in text
    page = (tmp_path / "report.html").read_text(encoding="utf-8")
    for needle in ("VERIFIED", "@page", "A4", "KVKK m.12", "GDPR md.32", "ISO/IEC 42001 9.1", "p50 / p95", "<html lang=\"tr\">"):
        assert needle in page.replace("size: A4", "A4") or needle in page, needle
    for forbidden in ("http://", "https://", "<script", "<link", "@import", "src="):
        assert forbidden not in page, forbidden
    assert json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))["chain"]["verdict"] == "VERIFIED"


def test_html_report_shows_tamper_and_escapes_everything(tmp_path):
    ledger = _filled(tmp_path / "ledger.db")
    with closing(sqlite3.connect(str(ledger.path))) as conn:
        conn.execute("UPDATE ledger SET action = 'ALLOWED' WHERE seq = 2")
        conn.commit()
    report = compliance_report.build_report(ledger)
    assert report["chain"]["verdict"] == "TAMPER_DETECTED" and report["chain"]["first_bad_seq"] == 2
    page = compliance_report.render_html(report)
    assert "TAMPER_DETECTED" in page and 'class="verdict bad"' in page
    assert compliance_report._e('<img src=x onerror=alert(1)>"') == "&lt;img src=x onerror=alert(1)&gt;&quot;"


def test_empty_ledger_still_produces_a_valid_report(tmp_path):
    report = compliance_report.build_report(Ledger(tmp_path / "empty.db"))
    assert report["period"] == {"from": None, "to": None, "entries": 0} and report["chain"]["verdict"] == "VERIFIED"
    page = compliance_report.render_html(report)
    assert "Kayıtlı varlık yok" in page and "ölçülmedi" in page


# ------------------------------------------------------------------ snippets
def test_config_snippets_contain_the_exact_connection_lines():
    code, out, _ = _cli("config-snippets", "--port", "8787")
    assert code == 0
    for line in ("ANTHROPIC_BASE_URL=http://127.0.0.1:8787", "OPENAI_BASE_URL=http://127.0.0.1:8787/v1", '$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787"',
                 '"mcp-wrap"', "mcpServers", "X-Veritas-Agent"):
        assert line in out, line
    code, only, _ = _cli("config-snippets", "--target", "claude-code", "--port", "9001")
    assert code == 0 and "ANTHROPIC_BASE_URL=http://127.0.0.1:9001" in only and "OPENAI_BASE_URL" not in only
    mcp = json.loads(snippets.render("mcp"))
    assert mcp["mcpServers"]["files"]["args"][:3] == ["-m", "veritas_gate", "mcp-wrap"] and "--" in mcp["mcpServers"]["files"]["args"]
    with pytest.raises(ValueError):
        snippets.render("vim")


def test_snippets_and_report_endpoints_over_http(make_proxy):
    proxy = make_proxy()
    body = json.loads(proxy.request("GET", "/api/snippets")[2])
    assert set(body["targets"]) == set(snippets.TARGETS) and f"http://127.0.0.1:{proxy.port}" in body["targets"]["claude-code"]
    status, headers, raw = proxy.request("GET", "/api/export-report?format=json")
    assert status == 200 and "attachment" in headers["content-disposition"] and json.loads(raw)["chain"]["verdict"] == "VERIFIED"
    assert proxy.request("GET", "/api/export-report?format=exe")[0] == 400


# ------------------------------------------------------------------ launcher
def test_pid_alive_is_true_for_this_process_and_false_after_exit():
    assert launcher.pid_alive(os.getpid()) is True
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    assert launcher.pid_alive(child.pid) is False and launcher.pid_alive(0) is False and launcher.pid_alive(-5) is False


def test_single_instance_guard_opens_the_browser_and_does_not_start_a_second_server(tmp_path):
    pid_file = tmp_path / "gate.pid"
    pid_file.write_text(str(os.getpid()), encoding="utf-8")
    with socket.socket() as holder:
        holder.bind(("127.0.0.1", 0))
        holder.listen()
        port = holder.getsockname()[1]
        opened, started = [], []
        code = launcher.main(port, pid_path=pid_file, open_browser=opened.append, serve_fn=started.append)
    assert code == 0 and started == [] and opened == [f"http://127.0.0.1:{port}/"]
    assert pid_file.read_text(encoding="utf-8") == str(os.getpid())  # the running instance's pid file is left alone


def test_stale_pid_file_is_replaced_and_removed_on_exit(tmp_path):
    dead = subprocess.Popen([sys.executable, "-c", "pass"])
    dead.wait()
    pid_file = tmp_path / "gate.pid"
    pid_file.write_text(str(dead.pid), encoding="utf-8")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    seen = {}

    def fake_serve(config):
        seen["pid_during"] = pid_file.read_text(encoding="utf-8")
        seen["port"] = config.port
        seen["host"] = config.host

    opened = []
    assert launcher.main(port, pid_path=pid_file, open_browser=opened.append, serve_fn=fake_serve) == 0
    assert seen == {"pid_during": str(os.getpid()), "port": port, "host": "127.0.0.1"} and opened == [f"http://127.0.0.1:{port}/"]
    assert not pid_file.exists()


def test_live_pid_without_an_open_port_counts_as_stale(tmp_path):
    pid_file = tmp_path / "gate.pid"
    pid_file.write_text(str(os.getpid()), encoding="utf-8")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    assert launcher.running_instance(pid_file, port) is None and not pid_file.exists()
    pid_file.write_text("not a pid", encoding="utf-8")
    assert launcher.running_instance(pid_file, port) is None


def test_pyw_launcher_is_a_thin_windowless_entry_point():
    source = (ROOT / "launch_veritas_gate.pyw").read_text(encoding="utf-8")
    assert "from veritas_gate.launcher import main" in source and "print(" not in source and "input(" not in source
    assert "pythonw" in (ROOT / "README.md").read_text(encoding="utf-8").lower() or "launch_veritas_gate.pyw" in (ROOT / "README.md").read_text(encoding="utf-8")
