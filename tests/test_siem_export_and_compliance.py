"""SIEM export (ArcSight CEF + ECS JSONL) from the audit-only database, and the regulation mapping in the A4 report.

No raw value can reach an export; a hand-edited row cannot inject a CEF field, break a header or start a second line.
Browser checks use the DOM and geometry only (no screenshot is written or opened)."""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

from tests.conftest import SECRETS
from veritas_gate.__main__ import main
from veritas_gate.audit import aegis_seal, shadow_report, siem_export
from veritas_gate.audit.audit_mode import AuditSink, window_summary

LATER = datetime.now(UTC) + timedelta(minutes=5)
RAW = [*SECRETS.values(), "ayse.yilmaz", "532 123 45 67"]
VIEWPORTS = {"mobile-390x844": (390, 844), "desktop-1440x900": (1440, 900)}
EVIL = "evil|app=x\nCEF:0|Fake|Fake|1|9|forged|10|cs9=pwned\\"


def make_db(tmp_path: Path) -> Path:
    sink = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    body = {"messages": [{"role": "user", "content": " ".join(SECRETS.values())}]}
    sink.observe(body, "excel-copilot", "api.openai.com")
    sink.observe(body, "vscode", "api.anthropic.com")
    sink.flush()
    sink.close()
    return tmp_path / "audit_ledger.db"


def add_hostile_rows(db: Path) -> None:
    conn = sqlite3.connect(db)
    conn.execute("INSERT INTO audit_events (ts_utc, app_name, target_host, entity_type, count, fingerprint_8, severity) VALUES (?,?,?,?,?,?,?)",
                 ("2026-12-07T10:00:00Z", EVIL, "h=1|x", "IBAN" + chr(7) + "|x=y", 2, "deadbeef", "high"))
    conn.execute("INSERT INTO audit_events (ts_utc, app_name, target_host, entity_type, count, fingerprint_8, severity) VALUES (?,?,?,?,?,?,?)",
                 ("not-a-time\n", "a\\", "=", "EMAIL", 1, "cafebabe", "weird"))
    conn.commit()
    conn.close()


def split_cef(line: str) -> tuple[list[str], str]:
    parts = re.split(r"(?<!\\)\|", line, maxsplit=7)
    return parts[:7], parts[7]


# ------------------------------------------------------------------------------------------------ CEF
def test_cef_has_the_v36_header_one_line_per_event_and_no_raw_value(tmp_path):
    db = make_db(tmp_path)
    text = siem_export.export(db, "cef", "finance-kvkk")
    lines = text.splitlines()
    assert len(lines) == len(siem_export.read_events(db)) >= 8 and text.endswith("\n")
    for line in lines:
        header, ext = split_cef(line)
        assert header[:4] == ["CEF:0", "VeritasGate", "ShadowAIDLP", "3.6"] and header[6] in {"3", "5", "8", "10"}
        assert "cs4=finance-kvkk" in ext and "cs5=AUDITED" in ext and re.search(r"rt=\d{13}", ext)
    data = text.encode("utf-8")
    assert not any(piece.encode("utf-8") in data for piece in RAW)
    assert siem_export.export(db, "cef") == siem_export.export(db, "cef")


def test_hostile_database_rows_cannot_inject_cef_fields_break_a_header_or_add_a_line(tmp_path):
    db = make_db(tmp_path)
    clean_count = len(siem_export.read_events(db))
    add_hostile_rows(db)
    text = siem_export.export(db, "cef")
    lines = text.split("\n")[:-1]
    assert len(lines) == clean_count + 2 and "\r" not in text
    for line in lines:
        header, ext = split_cef(line)
        assert len(header) == 7 and line.startswith("CEF:0|VeritasGate|ShadowAIDLP|3.6|")
        assert len(re.findall(r"(?<!\\)=", ext)) == 14  # exactly the 14 keys and labels we wrote; no value added an unescaped '='
    hostile = lines[clean_count]
    assert "\\|" in hostile and "\\=" in hostile and "\\n" in hostile and "cs9=pwned" not in hostile.replace("cs9\\=pwned", "")
    assert hostile.count("CEF:0") == 1 or "CEF:0\\|Fake" in hostile  # the forged header text stays inside one escaped field
    trailing = lines[clean_count + 1]
    assert "app=a\\\\ " in trailing  # a trailing backslash is doubled, so it cannot escape the next separator
    assert "rt=0" in trailing and "cs3=weird" in trailing


@pytest.mark.parametrize("raw,expected", [("a|b", "a\\|b"), ("a\\b", "a\\\\b"), ("a\nb", "a b"), ("a\rb", "a b"), ("a=b", "a=b"), ("a\x07b", "ab")])
def test_header_escaping_rules(raw, expected):
    assert siem_export.cef_header(raw) == expected


@pytest.mark.parametrize("raw,expected", [("a=b", "a\\=b"), ("a|b", "a\\|b"), ("a\\b", "a\\\\b"), ("a\nb", "a\\nb"), ("a\r\nb", "a\\nb"), ("a\x00b", "ab")])
def test_extension_escaping_rules(raw, expected):
    assert siem_export.cef_ext(raw) == expected


# ------------------------------------------------------------------------------------------------ ECS JSONL
def test_ecs_jsonl_schema_types_and_determinism(tmp_path):
    db = make_db(tmp_path)
    add_hostile_rows(db)
    text = siem_export.export(db, "jsonl", "legal-nda")
    lines = text.split("\n")[:-1]
    assert len(lines) == len(siem_export.read_events(db)) and siem_export.export(db, "jsonl", "legal-nda") == text
    for line in lines:
        doc = json.loads(line)
        assert set(doc) == {"@timestamp", "ecs", "event", "destination", "service", "observer", "labels", "veritas_gate"}
        assert doc["ecs"] == {"version": "8.11.0"} and doc["observer"]["vendor"] == "VeritasGate" and doc["observer"]["product"] == "ShadowAIDLP"
        assert doc["event"]["kind"] == "alert" and doc["event"]["category"] == ["intrusion_detection"] and isinstance(doc["event"]["severity"], int)
        assert isinstance(doc["veritas_gate"]["count"], int) and doc["labels"]["profile"] == "legal-nda" and doc["labels"]["verdict"] == "AUDITED"
        assert isinstance(doc["destination"]["domain"], str) and isinstance(doc["service"]["name"], str) and set(doc["labels"]) == {"profile", "verdict", "severity", "fingerprint_8"}
    hostile = json.loads(lines[len(lines) - 2])
    assert hostile["service"]["name"].startswith("evil|app=x") and "\n" not in lines[len(lines) - 2]


def test_exports_hold_zero_raw_pii_bytes(tmp_path):
    db = make_db(tmp_path)
    for fmt in siem_export.FORMATS:
        assert not any(piece.encode("utf-8") in siem_export.export(db, fmt).encode("utf-8") for piece in RAW), fmt
    assert not any(piece.encode("utf-8") in b"".join(p.read_bytes() for p in tmp_path.glob("audit_ledger.db*")) for piece in RAW)


# ------------------------------------------------------------------------------------------------ CLI
def test_cli_exports_cef_and_jsonl_and_refuses_bad_requests(tmp_path, capsys):
    db = make_db(tmp_path)
    for fmt, name in (("cef", "e.cef"), ("jsonl", "e.jsonl")):
        assert main(["export-siem", "--db", str(db), "--format", fmt, "--out", str(tmp_path / name), "--profile", "strict-all"]) == 0
        assert (tmp_path / name).read_text(encoding="utf-8") == siem_export.export(db, fmt, "strict-all")
    capsys.readouterr()
    for argv in (["export-siem", "--db", str(db), "--format", "ocsf"], ["export-siem", "--db", str(tmp_path / "missing.db"), "--format", "cef"],
                 ["export-siem", "--format", "jsonl"], ["export-siem", "--db", str(db), "--format", "cef", "--profile", "nope"]):
        assert main(argv) == 1
        err = capsys.readouterr().err
        assert err.startswith("export-siem refused:") and "Traceback" not in err and str(tmp_path) not in err


# ------------------------------------------------------------------------------------------------ A4 regulation map + AEGIS row
def _lock(path: Path) -> Path:
    body = {"schema": "aegis.lock/1", "tool_version": "1.4.0", "subject": "demo", "files": {"a.py": {"sha256": "a" * 64, "size": 1, "capabilities": {}}},
            "graph": {"capability_levels": {f"c{i}": None for i in range(7)}, "finding_keys": [], "mcp_tools": {}, "verdict": "WARN"}}
    import hashlib

    seal = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
    path.write_text(json.dumps({**body, "seal": seal}), encoding="utf-8")
    return path


def build_report(tmp_path: Path) -> tuple[Path, str]:
    db = make_db(tmp_path)
    lock = aegis_seal.inspect_lock(_lock(tmp_path / "aegis.lock.json"))
    return shadow_report.build(db, tmp_path / "rapor.html", now=LATER, supply_chain=lock)


def test_a4_report_maps_kvkk_and_eu_ai_act_with_the_aegis_row_inside_the_seal(tmp_path):
    out, seal = build_report(tmp_path)
    page = out.read_text(encoding="utf-8")
    for needle in ("Regülasyon Eşleme Özeti", "KVKK Madde 12", "EU AI Act Madde 50", "2 Ağustos 2026", "2 Aralık 2026", "Supply-Chain Lock Status", "karar WARN",
                   "hukuki görüş değil", seal):
        assert needle in page, needle
    summary = window_summary(tmp_path / "audit_ledger.db", now=LATER)
    assert seal != shadow_report.seal_of(summary)  # the AEGIS block is part of it
    assert seal == shadow_report.seal_of({**summary, "aegis": shadow_report.aegis_block(aegis_seal.inspect_lock(tmp_path / "aegis.lock.json"))})
    assert "style=" not in page.split("</style>")[1] and "<script" not in page.lower() and not any(piece in page for piece in RAW)
    assert re.search(r"\d+ hassas değer çıkışı ve \d+ farklı parmak izi", page)


# ------------------------------------------------------------------------------------------------ real browser
@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        engine = pw.chromium.launch()
        yield engine
        engine.close()


def _watch(page, seen) -> None:
    page.on("console", lambda msg: seen["console_errors"].append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda exc: seen["console_errors"].append(str(exc)))
    page.on("request", lambda request: seen["external"].append(request.url) if not request.url.startswith(("file:", "data:", "about:", "http://127.0.0.1")) else None)


def _assert_fits(page) -> None:
    metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
    assert metrics["sw"] <= metrics["cw"], metrics
    offenders = page.evaluate("""() => [...document.querySelectorAll('body *')].filter(e => { const r = e.getBoundingClientRect();
        return r.width > 0 && (r.right > document.documentElement.clientWidth + 1 || r.left < -1); }).map(e => e.tagName + '.' + e.className)""")
    assert offenders == []
    assert page.evaluate("document.querySelectorAll('[style]').length") == 0


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_a4_report_with_the_regulation_table_fits_both_widths_without_errors(browser, tmp_path, label):
    out, _seal = build_report(tmp_path)
    width, height = VIEWPORTS[label]
    context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1)
    page, seen = context.new_page(), {"console_errors": [], "external": []}
    _watch(page, seen)
    try:
        page.goto(out.as_uri())
        _assert_fits(page)
        assert page.locator("h2", has_text="Regülasyon Eşleme Özeti").count() == 1
        assert seen["console_errors"] == [] and seen["external"] == [], seen
        page.emulate_media(media="print")
        pdf = page.pdf(format="A4", prefer_css_page_size=True)
        assert 1 <= len(re.findall(rb"/Type\s*/Page(?![a-z])", pdf)) <= 2
    finally:
        context.close()


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_cockpit_fits_both_widths_without_errors_or_external_requests(browser, make_proxy, tmp_path, label):
    sink = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    try:
        proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=sink)
        width, height = VIEWPORTS[label]
        context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1)
        page, seen = context.new_page(), {"console_errors": [], "external": []}
        _watch(page, seen)
        try:
            page.goto(f"http://127.0.0.1:{proxy.port}/")
            page.wait_for_selector("#audit-state:text-matches('^aktif')")
            _assert_fits(page)
            assert seen["console_errors"] == [] and seen["external"] == [], seen
        finally:
            context.close()
    finally:
        sink.close()
