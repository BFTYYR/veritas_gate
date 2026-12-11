"""v3.8.0: Tk-free web panel (the standalone zip has no tkinter), cockpit config/SIEM/support-bundle routes, CSRF and token armour."""
from __future__ import annotations

import http.client
import io
import json
import subprocess
import sys
import threading
import time
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from veritas_gate import launcher
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.installer import embed_builder
from veritas_gate.proxy.llm_proxy import ProxyConfig, create_server

ROOT = Path(__file__).resolve().parents[1]
TCKN = "10000000146"
IBAN = "TR330006100519786457841326"
GOOD = {"mode": "enforce", "profile": "legal-nda", "redaction_mode": "fpe"}


def call(url: str, method: str = "GET", body: object = None, headers: dict | None = None) -> tuple[int, bytes, dict]:
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    send = {"Content-Type": "application/json", **(headers or {})}
    try:
        conn.request(method, parts.path + (f"?{parts.query}" if parts.query else ""), None if body is None else json.dumps(body), send)
        reply = conn.getresponse()
        return reply.status, reply.read(), dict(reply.getheaders())
    finally:
        conn.close()


@pytest.fixture
def panel(tmp_path):
    stop, lines, result = threading.Event(), [], []
    data = tmp_path / "data"
    thread = threading.Thread(target=lambda: result.append(launcher.run_web_panel(0, data, open_browser=False, stop=stop, out=lines.append)), daemon=True)
    thread.start()
    deadline = time.monotonic() + 15
    while not any(line.startswith("READY ") for line in lines) and time.monotonic() < deadline:
        time.sleep(0.05)
    url = next(line.split(" ", 1)[1] for line in lines if line.startswith("READY "))
    yield {"url": url.rstrip("/"), "data": data}
    stop.set()
    thread.join(timeout=10)
    assert result == [0] and not thread.is_alive()


# ------------------------------------------------------------------------------------------------ the batch file and the launcher
def test_open_control_panel_bat_needs_neither_pythonw_nor_tk():
    text = embed_builder.BATCH_FILES["Open_Control_Panel.bat"]
    assert r".\python\python.exe -B -m veritas_gate web-panel" in text
    commands = " ".join(line for line in text.splitlines() if not line.lower().startswith("rem ")).lower()
    assert "pythonw" not in commands and ".pyw" not in commands and "tkinter" not in commands
    raw = embed_builder.crlf(text)
    assert raw.count(b"\r\n") == raw.count(b"\n") and b"runas" not in raw.lower()


def test_importing_the_cli_and_launcher_never_loads_tkinter():
    probe = "import sys, veritas_gate.__main__, veritas_gate.launcher; print('tkinter' in sys.modules)"
    done = subprocess.run([sys.executable, "-B", "-c", probe], cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
    assert done.stdout.strip() == "False", done.stderr


def test_web_panel_cli_starts_waits_for_health_and_stops(tmp_path):
    done = subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "web-panel", "--no-browser", "--seconds", "2", "--port", "0", "--data-dir", str(tmp_path / "d")],
                          cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
    assert done.returncode == 0 and done.stdout.startswith("READY http://127.0.0.1:") and (tmp_path / "d").is_dir()


def test_web_panel_opens_the_browser_only_on_loopback_and_only_when_asked(tmp_path):
    opened: list[str] = []
    stop = threading.Event()
    stop.set()
    assert launcher.run_web_panel(0, tmp_path / "a", open_browser=True, stop=stop, opener=opened.append, out=lambda _line: None) == 0
    assert len(opened) == 1 and opened[0].startswith("http://127.0.0.1:") and opened[0].endswith("/")
    opened.clear()
    assert launcher.run_web_panel(0, tmp_path / "b", open_browser=False, stop=stop, opener=opened.append, out=lambda _line: None) == 0 and opened == []


def test_web_panel_reports_a_bind_failure_instead_of_crashing(tmp_path, monkeypatch):
    lines: list[str] = []

    def refuse(_config):
        raise OSError(10048, "Address already in use")

    monkeypatch.setattr(launcher, "create_server", refuse)
    assert launcher.run_web_panel(8787, tmp_path / "c", open_browser=False, stop=threading.Event(), out=lines.append) == 1
    assert lines and "could not start" in lines[0]


# ------------------------------------------------------------------------------------------------ cockpit routes
def test_cockpit_config_applies_instantly_and_is_saved_atomically(panel):
    base = panel["url"]
    status, body, _ = call(base + "/api/audit-status")
    assert status == 200 and json.loads(body)["audit_only"] is True
    status, body, _ = call(base + "/api/cockpit/config", "POST", GOOD)
    assert status == 200 and json.loads(body) == {**GOOD, "saved": True}
    live = json.loads(call(base + "/api/audit-status")[1])
    assert live["audit_only"] is False and live["profile"] == "legal-nda" and live["redaction_mode"] == "fpe"
    saved = json.loads((panel["data"] / "config.json").read_text(encoding="utf-8"))
    assert {k: saved[k] for k in GOOD} == GOOD and not list(panel["data"].glob("*.tmp"))
    assert json.loads(call(base + "/api/cockpit/config", "POST", {**GOOD, "mode": "audit-only", "profile": "default", "redaction_mode": "mask"})[1])["saved"] is True
    assert json.loads(call(base + "/api/audit-status")[1])["audit_only"] is True


@pytest.mark.parametrize("bad", [{"mode": "off", "profile": "default", "redaction_mode": "mask"}, {"mode": "enforce", "profile": "nope", "redaction_mode": "mask"},
                                 {"mode": "enforce", "profile": "default", "redaction_mode": "rot13"}, {"mode": "enforce"}, {"mode": 1, "profile": 2, "redaction_mode": 3}, [], "x"])
def test_bad_config_is_a_400_and_changes_nothing(panel, bad):
    before = json.loads(call(panel["url"] + "/api/audit-status")[1])
    status, _body, _ = call(panel["url"] + "/api/cockpit/config", "POST", bad)
    after = json.loads(call(panel["url"] + "/api/audit-status")[1])
    assert status == 400 and before["profile"] == after["profile"] and before["audit_only"] == after["audit_only"]


def test_a_foreign_origin_or_host_is_403_on_every_cockpit_route_and_changes_nothing(panel):
    base = panel["url"]
    for headers in ({"Origin": "https://evil.example"}, {"Origin": "http://127.0.0.1.evil.example"}):
        assert call(base + "/api/cockpit/config", "POST", GOOD, headers)[0] == 403
        assert call(base + "/api/cockpit/export-siem?format=cef", "GET", None, headers)[0] == 403
        assert call(base + "/api/cockpit/support-bundle", "GET", None, headers)[0] == 403
    assert call(base + "/api/cockpit/config", "POST", GOOD, {"Host": "evil.example"})[0] == 403
    assert json.loads(call(base + "/api/audit-status")[1])["audit_only"] is True
    assert call(base + "/api/cockpit/config", "POST", GOOD, {"Origin": base})[0] == 200  # the cockpit's own origin is fine


def test_a_configured_token_is_required_on_cockpit_routes(tmp_path):
    server, _app = create_server(ProxyConfig(port=0, ledger_path=tmp_path / "l.db", token="s3cret-local-token", audit_db_path=tmp_path / "a.db"))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        good = {"X-VeritasGate-Token": "s3cret-local-token"}
        assert call(base + "/api/cockpit/config", "POST", GOOD)[0] == 401
        assert call(base + "/api/cockpit/config", "POST", GOOD, {"X-VeritasGate-Token": "wrong"})[0] == 401
        assert call(base + "/api/cockpit/support-bundle")[0] == 401 and call(base + "/api/cockpit/export-siem?format=cef")[0] == 401
        assert call(base + "/api/cockpit/config", "POST", GOOD, good)[0] == 200
        assert call(base + "/api/cockpit/support-bundle", "GET", None, good)[0] == 200
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_siem_downloads_and_support_bundle_carry_zero_raw_pii(panel):
    sink = AuditSink(panel["data"] / "audit_ledger.db", enterprise_kinds=True)
    sink.observe({"messages": [{"content": f"musteri {TCKN} hesap {IBAN}"}]}, "excel-copilot", "api.openai.com")
    sink.flush()
    sink.close()
    base = panel["url"]
    status, cef, headers = call(base + "/api/cockpit/export-siem?format=cef")
    assert status == 200 and cef.startswith(b"CEF:0|") and "attachment" in headers["Content-Disposition"]
    status, jsonl, _ = call(base + "/api/cockpit/export-siem?format=jsonl")
    assert status == 200 and json.loads(jsonl.splitlines()[0])
    assert call(base + "/api/cockpit/export-siem?format=xml")[0] == 400
    status, archive, headers = call(base + "/api/cockpit/support-bundle")
    assert status == 200 and headers["Content-Type"] == "application/zip" and zipfile.is_zipfile(io.BytesIO(archive))
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        names = bundle.namelist()
        blob = archive + b"".join(bundle.read(n) for n in names)
        assert "MANIFEST.sha256" in names and json.loads(bundle.read("doctor.json"))["verdict"] == "PASS"
    for raw in (TCKN, IBAN):
        assert raw.encode() not in cef + jsonl + blob


def test_siem_download_without_audit_data_is_a_clear_404(tmp_path):
    server, _app = create_server(ProxyConfig(port=0, ledger_path=tmp_path / "l.db"))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        assert call(f"http://127.0.0.1:{server.server_address[1]}/api/cockpit/export-siem?format=cef")[0] == 404
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_the_web_assets_stay_clean():
    html = (ROOT / "veritas_gate" / "web" / "index.html").read_text(encoding="utf-8")
    script = (ROOT / "veritas_gate" / "web" / "app.js").read_text(encoding="utf-8")
    assert "style=" not in html and "innerHTML" not in script and "http://" not in html and "https://" not in html
    for control in ("cfg-mode", "cfg-profile", "cfg-redaction", "cfg-save", "dl-cef", "dl-jsonl", "dl-bundle"):
        assert f'id="{control}"' in html
