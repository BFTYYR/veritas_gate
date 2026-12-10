"""Passive audit-only mode and the A4 Shadow-AI report: nothing blocked, nothing changed, and not one raw value in the database or the page.

Playwright checks use the DOM, getBoundingClientRect, console and network records only; no screenshot is written or opened.
"""
from __future__ import annotations

import json
import queue
import re
import sqlite3
from datetime import UTC, datetime, timedelta
from unittest import mock

import pytest
from playwright.sync_api import sync_playwright

from tests.conftest import PROMPT, SECRETS
from veritas_gate.__main__ import build_parser, main
from veritas_gate.audit import audit_mode, shadow_report
from veritas_gate.audit.audit_mode import AuditSink, exposure_score, window_summary

RAW_PIECES = [*SECRETS.values(), "ayse.yilmaz", "Ab3dE5gH7jK9", "532 123 45 67", "TR3300061005", "4111 1111"]
BODY = {"model": "m", "messages": [{"role": "user", "content": PROMPT}]}
VIEWPORTS = {"mobile-390x844": (390, 844), "desktop-1440x900": (1440, 900)}
LATER = datetime.now(UTC) + timedelta(minutes=5)


def storage_bytes(directory) -> bytes:
    return b"".join(path.read_bytes() for path in sorted(directory.glob("audit_ledger.db*")))


def assert_no_raw(blob: bytes) -> None:
    for piece in RAW_PIECES:
        assert piece.encode("utf-8") not in blob, piece


@pytest.fixture
def sink(tmp_path):
    made = AuditSink(tmp_path / "audit_ledger.db")
    yield made
    made.close()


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


# ---------------------------------------------------------------------------------------------- the proxy in passive mode
def test_audit_only_forwards_the_request_untouched_and_the_client_gets_the_reply_unchanged(make_proxy, upstream, sink):
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=sink)
    status, _headers, data = proxy.request("POST", "/v1/chat/completions", BODY, {"X-Veritas-Agent": "excel-copilot"})
    assert status == 200
    sent = upstream.requests[-1]["body"].decode("utf-8")
    assert all(value in sent for value in (SECRETS["iban"], SECRETS["tckn"], SECRETS["email"]))  # passthrough: nothing was masked or slowed down
    assert json.loads(data)["choices"][0]["message"]["content"] == "Echo: " + PROMPT


def test_the_audit_database_and_its_wal_hold_no_raw_value_only_counts_fingerprints_and_labels(make_proxy, sink, tmp_path):
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=sink)
    proxy.request("POST", "/v1/chat/completions", BODY, {"X-Veritas-Agent": "excel-copilot"})
    proxy.request("POST", "/v1/chat/completions", BODY, {"X-Veritas-Agent": "excel-copilot"})
    sink.flush()
    assert_no_raw(storage_bytes(tmp_path))  # live: the WAL file is still open
    conn = sqlite3.connect(str(tmp_path / "audit_ledger.db"))
    rows = conn.execute("SELECT ts_utc, app_name, target_host, entity_type, count, fingerprint_8, severity FROM audit_events ORDER BY id").fetchall()
    assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    conn.close()
    assert {row[3] for row in rows} == {"IBAN", "TCKN", "CARD", "PHONE", "EMAIL", "APIKEY"}
    assert all(re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", row[0]) and row[1] == "excel-copilot" and row[2] == "127.0.0.1" for row in rows)
    assert all(re.fullmatch(r"[0-9a-f]{8}", row[5]) and row[4] >= 1 for row in rows)
    assert {row[6] for row in rows} == {"critical", "high", "medium", "low"}
    assert len(rows) == 12 and len({row[5] for row in rows}) == 6  # the second request repeats the same six fingerprints
    sink.close()
    assert_no_raw(storage_bytes(tmp_path))  # and after the checkpoint


def test_enforce_still_blocks_and_records_nothing_in_the_passive_ledger(make_proxy, upstream, sink):
    proxy = make_proxy(mode="BLOCK_ON_LEAK", audit_sink=sink)
    status, _headers, data = proxy.request("POST", "/v1/chat/completions", BODY)
    sink.flush()
    assert status == 403 and json.loads(data)["error"]["type"] == "veritas_gate_blocked"
    assert upstream.requests == []
    assert window_summary(sink.path, now=LATER)["totals"]["events"] == 0


def test_fpe_redaction_through_the_real_proxy_hides_the_values_upstream_and_restores_them_for_the_client(make_proxy, upstream):
    proxy = make_proxy(mode="REDACT_FORWARD", token_mode="fpe")
    status, _headers, data = proxy.request("POST", "/v1/chat/completions", BODY)
    sent = upstream.requests[-1]["body"].decode("utf-8")
    assert status == 200
    for value in (SECRETS["iban"], SECRETS["tckn"], SECRETS["email"], SECRETS["card"]):
        assert value not in sent
    assert "@redacted.local" in sent
    assert json.loads(data)["choices"][0]["message"]["content"] == "Echo: " + PROMPT


def test_the_audit_status_endpoint_reports_counts_only(make_proxy, sink):
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=sink, token_mode="fpe")
    proxy.request("POST", "/v1/chat/completions", BODY)
    sink.flush()
    status, _headers, data = proxy.request("GET", "/api/audit-status")
    body = json.loads(data)
    assert status == 200 and body["audit_only"] is True and body["redaction_mode"] == "fpe"
    assert body["audit"]["leaks"] == 6 and 0 < body["audit"]["score"] < 100 and body["audit"]["dropped"] == 0
    assert_no_raw(data)


def test_the_audit_status_endpoint_says_disabled_when_no_sink_is_attached(make_proxy):
    status, _headers, data = make_proxy(mode="REDACT_FORWARD").request("GET", "/api/audit-status")
    body = json.loads(data)
    assert status == 200 and (body["audit_enabled"], body["audit_only"], body["audit"], body["redaction_mode"]) == (False, False, None, "mask")


def test_a_full_queue_drops_the_observation_and_never_blocks_or_raises(sink):
    with mock.patch.object(sink._queue, "put_nowait", side_effect=queue.Full):
        assert sink.observe(BODY, "app", "host") is False
    assert sink.dropped == 1


# ---------------------------------------------------------------------------------------------- score
def test_exposure_score_is_integer_bounded_and_monotonic():
    assert exposure_score({}) == 0
    assert exposure_score({"low": 1}) == 0 and exposure_score({"critical": 15}) == 50
    scores = [exposure_score({"critical": n}) for n in range(0, 400, 7)]
    assert scores == sorted(scores) and max(scores) < 100 and all(isinstance(s, int) for s in scores)


# ---------------------------------------------------------------------------------------------- the A4 report
def _fill(sink, make_proxy):
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=sink)
    for agent in ("excel-copilot", "excel-copilot", "gpt-desktop"):
        proxy.request("POST", "/v1/chat/completions", BODY, {"X-Veritas-Agent": agent})
    sink.flush()


def test_report_obeys_the_hard_rules_contains_the_summary_and_no_raw_value(make_proxy, sink, tmp_path):
    _fill(sink, make_proxy)
    out, seal = shadow_report.build(sink.path, tmp_path / "rapor.html", now=LATER)
    page = out.read_text(encoding="utf-8")
    for banned in ("<script", 'style="', "innerHTML", "href=\"http", "src=\"http", "url(", "@import", "@@"):
        assert banned not in page, banned
    for needed in ("Shadow-AI Risk Raporu", "excel-copilot", "gpt-desktop", "Veri sınıfı dağılımı", "Uygulama bazlı risk matrisi", "audit-only", "fpe", "enforce", "SHA-256", seal):
        assert needed in page, needed
    assert_no_raw(page.encode("utf-8"))
    summary = window_summary(sink.path, now=LATER)
    assert summary["apps"][0]["app"] == "excel-copilot" and summary["totals"]["leaks"] == 18


def test_seal_is_reproducible_and_changes_with_any_number(make_proxy, sink, tmp_path):
    _fill(sink, make_proxy)
    first = shadow_report.build(sink.path, tmp_path / "a.html", now=LATER)[1]
    assert shadow_report.build(sink.path, tmp_path / "b.html", now=LATER)[1] == first
    make_proxy(mode="AUDIT_ONLY", audit_sink=sink).request("POST", "/v1/chat/completions", BODY, {"X-Veritas-Agent": "new-tool"})
    sink.flush()
    assert shadow_report.build(sink.path, tmp_path / "c.html", now=LATER)[1] != first


def test_an_empty_window_still_renders_a_valid_report(tmp_path):
    empty = AuditSink(tmp_path / "audit_ledger.db")
    try:
        out, _seal = shadow_report.build(empty.path, tmp_path / "bos.html", now=LATER)
    finally:
        empty.close()
    page = out.read_text(encoding="utf-8")
    assert "0/100" in page and "tespit edilen veri çıkışı yok" in page


def test_the_label_cleaner_keeps_only_a_short_plain_identifier():
    assert audit_mode.clean_label("<img src=x onerror=alert(1)>") == "img"
    assert audit_mode.clean_label("<b>x</b> tool/1.0") == "bx"
    assert audit_mode.clean_label("python-requests/2.31") == "python-requests"
    assert audit_mode.clean_label("") == "unknown" and audit_mode.clean_label(None) == "unknown" and len(audit_mode.clean_label("a" * 200)) == 40


def test_cli_serve_aliases_and_the_audit_report_command(make_proxy, sink, tmp_path, capsys):
    args = build_parser().parse_args(["serve", "--mode", "audit-only", "--redaction-mode", "fpe", "--audit-db", str(tmp_path / "x.db")])
    assert (args.mode, args.redaction_mode) == ("audit-only", "fpe")
    assert main(["audit-report", "--db", str(tmp_path / "missing.db"), "--out", str(tmp_path / "r.html")]) == 1
    _fill(sink, make_proxy)
    assert main(["audit-report", "--db", str(sink.path), "--out", str(tmp_path / "r.html"), "--days", "7"]) == 0
    result = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert re.fullmatch(r"[0-9a-f]{64}", result["seal_sha256"]) and (tmp_path / "r.html").is_file()


# ---------------------------------------------------------------------------------------------- real browser
@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_report_has_no_overflow_no_console_error_no_external_request(browser, make_proxy, sink, tmp_path, label):
    _fill(sink, make_proxy)
    out, _seal = shadow_report.build(sink.path, tmp_path / "rapor.html", now=LATER)
    width, height = VIEWPORTS[label]
    context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1)
    page, seen = context.new_page(), {"console_errors": [], "external": []}
    _watch(page, seen)
    try:
        page.goto(out.as_uri())
        metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
        assert metrics["sw"] <= metrics["cw"], metrics
        offenders = page.evaluate("""() => [...document.querySelectorAll('body *')].filter(e => { const r = e.getBoundingClientRect();
            return r.width > 0 && (r.right > document.documentElement.clientWidth + 1 || r.left < -1); }).map(e => e.tagName + '.' + e.className)""")
        assert offenders == []
        assert page.evaluate("document.querySelectorAll('[style]').length") == 0
        assert "tabular-nums" in page.evaluate("getComputedStyle(document.body).fontVariantNumeric")
        assert seen["console_errors"] == [] and seen["external"] == [], seen
    finally:
        context.close()


def test_report_prints_on_one_or_two_a4_sheets_and_nothing_is_clipped(browser, make_proxy, sink, tmp_path):
    _fill(sink, make_proxy)
    out, _seal = shadow_report.build(sink.path, tmp_path / "rapor.html", now=LATER)
    context = browser.new_context(viewport={"width": 794, "height": 1123})
    page = context.new_page()
    try:
        page.goto(out.as_uri())
        page.emulate_media(media="print")
        pdf = page.pdf(format="A4", prefer_css_page_size=True, print_background=False)
        assert 1 <= len(re.findall(rb"/Type\s*/Page(?![a-z])", pdf)) <= 2
    finally:
        context.close()


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_cockpit_audit_card_shows_the_state_downloads_the_report_and_stays_touch_friendly(browser, make_proxy, sink, label):
    _fill(sink, make_proxy)
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=sink, token_mode="fpe")
    width, height = VIEWPORTS[label]
    context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1, accept_downloads=True)
    page, seen = context.new_page(), {"console_errors": [], "external": []}
    _watch(page, seen)
    try:
        page.goto(f"http://127.0.0.1:{proxy.port}/")
        page.wait_for_selector("#audit-state:text-matches('^aktif')")  # selector wait: a string predicate is eval'd and the cockpit CSP forbids unsafe-eval
        assert page.inner_text("#audit-redaction") == "fpe"
        assert page.text_content("#h-audit") == "Pasif Denetim & FPE Durumu"
        metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
        assert metrics["sw"] <= metrics["cw"], metrics
        box = page.evaluate("(() => { const r = document.getElementById('audit-report').getBoundingClientRect(); return [r.width, r.height]; })()")
        assert box[0] >= 43.5 and box[1] >= 43.5
        with page.expect_download() as info:
            page.click("#audit-report")
        path = info.value.path()
        assert path is not None and b"Shadow-AI Risk Raporu" in open(path, "rb").read()
        assert page.evaluate("document.querySelectorAll('[style]').length") == 0
        assert seen["console_errors"] == [] and seen["external"] == [], seen
    finally:
        context.close()
