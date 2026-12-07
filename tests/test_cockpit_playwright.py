"""The cockpit in a real Chromium at phone and desktop size. Screenshots are the proof files under artifacts/veritas_ui_proof/."""
from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright

from tests.conftest import PROMPT, SECRETS
from tests.test_file_airlock import _docx
from veritas_gate.policy.rules import PolicyRules

PROOF = Path(__file__).resolve().parents[1] / "artifacts" / "veritas_ui_proof"
VIEWPORTS = {"mobile-390x844": (390, 844), "desktop-1440x900": (1440, 900)}


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        engine = pw.chromium.launch()
        yield engine
        engine.close()


def _open(browser, proxy, size, **context_options):
    context = browser.new_context(viewport={"width": size[0], "height": size[1]}, device_scale_factor=1, **context_options)
    page = context.new_page()
    seen = {"console_errors": [], "page_errors": [], "external": [], "requests": []}
    page.on("console", lambda msg: seen["console_errors"].append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda exc: seen["page_errors"].append(str(exc)))

    def watch(request) -> None:
        seen["requests"].append(request.url)
        if not request.url.startswith((f"http://127.0.0.1:{proxy.port}", "data:", "about:", "blob:")):
            seen["external"].append(request.url)

    page.on("request", watch)
    page.goto(f"http://127.0.0.1:{proxy.port}/")
    expect(page.locator("#health")).to_have_attribute("data-state", "ok", timeout=15000)
    return context, page, seen


def _shot(page, name: str) -> None:
    PROOF.mkdir(parents=True, exist_ok=True)
    page.screenshot(path=str(PROOF / f"{name}.png"), full_page=True)


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_layout_has_no_overflow_no_console_error_no_external_request(browser, make_proxy, label):
    proxy = make_proxy()
    context, page, seen = _open(browser, proxy, VIEWPORTS[label])
    try:
        metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, bw: document.body.scrollWidth})")
        assert metrics["sw"] <= metrics["cw"] and metrics["bw"] <= metrics["cw"], metrics
        offenders = page.evaluate(
            """() => [...document.querySelectorAll('body *')].filter(e => { const r = e.getBoundingClientRect();
                 return r.width > 0 && (r.right > document.documentElement.clientWidth + 1 || r.left < -1); }).map(e => e.tagName + '#' + e.id)"""
        )
        assert offenders == []
        small = page.evaluate(
            """() => [...document.querySelectorAll('button, a[href], input, textarea, select')].filter(e => { const r = e.getBoundingClientRect();
                 return r.height > 0 && (r.height < 43.5 || r.width < 43.5) && e.tagName !== 'TEXTAREA'; }).map(e => (e.id || e.className) + ' ' + Math.round(e.getBoundingClientRect().width) + 'x' + Math.round(e.getBoundingClientRect().height))"""
        )
        assert small == [], f"touch targets under 44px: {small}"
        assert page.evaluate("getComputedStyle(document.querySelector('#stat-requests')).fontVariantNumeric").find("tabular-nums") >= 0
        assert seen["console_errors"] == [] and seen["page_errors"] == [], seen
        assert seen["external"] == [], seen["external"]
        assert all(url.startswith(f"http://127.0.0.1:{proxy.port}") for url in seen["requests"])
        assert page.locator("#health-text").inner_text().startswith("Bağlı")
        _shot(page, f"cockpit_{label}_empty")
    finally:
        context.close()


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_live_masking_lab_restores_and_leaves_dates_alone(browser, make_proxy, label):
    proxy = make_proxy()
    context, page, seen = _open(browser, proxy, VIEWPORTS[label])
    try:
        page.click("#lab-sample")
        page.click("#lab-run")
        expect(page.locator("#lab-masked")).not_to_be_empty()
        masked, restored = page.inner_text("#lab-masked"), page.inner_text("#lab-restored")
        assert "«VG:IBAN:01»" in masked and "TR3300061005" not in masked and "07.12.2026" in masked and "12.500 TL" in masked
        assert "TR330006100519786457841326" in restored and "4111 1111 1111 1111" in restored
        counts = page.inner_text("#lab-counts")
        assert "IBAN" in counts and "APIKEY" in counts
        page.fill("#lab-input", f"tek satır {SECRETS['email']}")
        page.click("#lab-run")
        expect(page.locator("#lab-masked")).to_contain_text("«VG:EMAIL:01»")
        assert SECRETS["email"] not in page.inner_text("#lab-masked") and SECRETS["email"] in page.inner_text("#lab-restored")
        assert seen["console_errors"] == [] and seen["external"] == []
        _shot(page, f"cockpit_{label}_lab")
    finally:
        context.close()


def test_mode_switch_blocked_counter_and_chain_verify_are_real(browser, make_proxy, upstream):
    proxy = make_proxy()
    context, page, _ = _open(browser, proxy, VIEWPORTS["desktop-1440x900"])
    try:
        assert page.get_attribute('.mode[data-mode="REDACT_FORWARD"]', "aria-pressed") == "true"
        page.click('.mode[data-mode="BLOCK_ON_LEAK"]')
        expect(page.locator('.mode[data-mode="BLOCK_ON_LEAK"]')).to_have_attribute("aria-pressed", "true")
        assert proxy.app.mode == "BLOCK_ON_LEAK"
        status, _, _ = proxy.request("POST", "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": PROMPT}]})
        assert status == 403 and upstream.requests == []
        expect(page.locator("#stat-blocked")).to_have_text("1", timeout=15000)
        page.click("#chain-verify")
        expect(page.locator("#chain-result")).to_have_attribute("data-state", "ok")
        assert "ZİNCİR SAĞLAM" in page.inner_text("#chain-result")
        _shot(page, "cockpit_desktop-1440x900_blocked_verified")
    finally:
        context.close()


def test_verify_button_shows_tamper_after_the_ledger_is_edited(browser, make_proxy):
    import sqlite3
    from contextlib import closing

    proxy = make_proxy()
    for _ in range(3):
        proxy.request("POST", "/api/test-sanitize", {"text": f"IBAN {SECRETS['iban']}"})
        proxy.app.ledger.append(session_id="ui", provider="openai", mode="AUDIT_ONLY", counts={"IBAN": 1}, action="AUDITED")
    context, page, _ = _open(browser, proxy, VIEWPORTS["mobile-390x844"])
    try:
        with closing(sqlite3.connect(str(proxy.app.ledger.path))) as conn:
            conn.execute("UPDATE ledger SET action = 'ALLOWED' WHERE seq = 2")
            conn.commit()
        page.click("#chain-verify")
        expect(page.locator("#chain-result")).to_have_attribute("data-state", "tamper")
        assert "MÜDAHALE TESPİT EDİLDİ" in page.inner_text("#chain-result") and "kayıt 2" in page.inner_text("#chain-result")
        _shot(page, "cockpit_mobile-390x844_tamper")
    finally:
        context.close()


def test_health_badge_reflects_the_real_server_not_navigator_online(browser, make_proxy):
    proxy = make_proxy()
    context, page, _ = _open(browser, proxy, VIEWPORTS["mobile-390x844"])
    try:
        assert page.evaluate("navigator.onLine") is True
        proxy.server.shutdown()
        proxy.server.server_close()
        expect(page.locator("#health")).to_have_attribute("data-state", "down", timeout=20000)
        assert page.evaluate("navigator.onLine") is True  # the browser still thinks it is online; the badge knows better
        assert "Bağlı" not in page.inner_text("#health-text")
        _shot(page, "cockpit_mobile-390x844_down")
    finally:
        context.close()


def test_reduced_motion_disables_animation_and_transitions(browser, make_proxy):
    proxy = make_proxy()
    context, page, _ = _open(browser, proxy, VIEWPORTS["desktop-1440x900"], reduced_motion="reduce")
    try:
        longest = page.evaluate(
            """() => Math.max(0, ...[...document.querySelectorAll('*')].map(e => { const s = getComputedStyle(e);
                 return Math.max(...s.animationDuration.split(',').map(parseFloat), ...s.transitionDuration.split(',').map(parseFloat)); }))"""
        )
        assert longest <= 0.001, longest
    finally:
        context.close()


def test_source_has_no_innerhtml_no_cdn_no_inline_script():
    web = Path(__file__).resolve().parents[1] / "veritas_gate" / "web"
    for name in ("app.js", "index.html", "styles.css"):
        text = (web / name).read_text(encoding="utf-8")
        assert "innerHTML" not in text and "outerHTML" not in text and "insertAdjacentHTML" not in text and "document.write" not in text, name
        assert "http://" not in text and "https://" not in text and "//cdn" not in text, name
    html = (web / "index.html").read_text(encoding="utf-8")
    assert "<script>" not in html and 'src="/app.js"' in html and 'href="/styles.css"' in html


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_v2_latency_mcp_counters_and_report_download(browser, make_proxy, label, tmp_path):
    proxy = make_proxy()
    for _ in range(3):
        assert proxy.request("POST", "/v1/chat/completions", {"model": "m", "messages": [{"role": "user", "content": f"IBAN {SECRETS['iban']}"}]})[0] == 200
    proxy.app.ledger.append(session_id="mcp1", provider="mcp_files__read__c2s", mode="BLOCK_ON_LEAK", counts={"IBAN": 1}, action="BLOCKED")
    proxy.app.ledger.append(session_id="mcp1", provider="mcp_files__read__s2c", mode="BLOCK_ON_LEAK", counts={"IDPI": 3}, action="BLOCKED")
    context, page, seen = _open(browser, proxy, VIEWPORTS[label], accept_downloads=True)
    try:
        expect(page.locator("#stat-mcp")).to_have_text("1", timeout=15000)
        expect(page.locator("#stat-idpi")).to_have_text("3")
        expect(page.locator("#lat-p50")).to_have_text(re.compile(r"^\d+\.\d$"))
        expect(page.locator("#lat-p95")).to_have_text(re.compile(r"^\d+\.\d$"))
        assert float(page.inner_text("#lat-p50")) <= float(page.inner_text("#lat-p95"))
        with page.expect_download() as html_download:
            page.click("#report-html")
        saved = tmp_path / "report.html"
        html_download.value.save_as(str(saved))
        html_text = saved.read_text(encoding="utf-8")
        assert html_download.value.suggested_filename == "veritas_gate_denetim_raporu.html"
        assert "VERIFIED" in html_text and SECRETS["iban"] not in html_text and "http://" not in html_text and "<script" not in html_text
        with page.expect_download() as json_download:
            page.click("#report-json")
        saved_json = tmp_path / "report.json"
        json_download.value.save_as(str(saved_json))
        report = json.loads(saved_json.read_text(encoding="utf-8"))
        assert report["chain"]["verdict"] == "VERIFIED" and report["audit"]["totals"]["mcp_calls"] == 1 and report["audit"]["totals"]["idpi_blocked"] == 3
        assert SECRETS["iban"] not in saved_json.read_text(encoding="utf-8")
        expect(page.locator("#report-status")).to_contain_text("İndirildi")
        status, headers, _ = proxy.request("GET", "/api/export-report?format=html")
        assert status == 200 and "attachment" in headers["content-disposition"]
        assert proxy.request("GET", "/api/export-report?format=pdf")[0] == 400
        assert seen["console_errors"] == [] and seen["page_errors"] == [] and seen["external"] == [], seen
    finally:
        context.close()


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_v2_connect_panel_opens_smoothly_copies_and_never_overflows(browser, make_proxy, label):
    proxy = make_proxy()
    context, page, seen = _open(browser, proxy, VIEWPORTS[label], permissions=["clipboard-read", "clipboard-write"])
    try:
        panel = page.locator("#connect-panel")
        style = panel.evaluate("e => { const s = getComputedStyle(e); return [s.transitionProperty, s.transitionDuration, s.transitionTimingFunction, s.gridTemplateRows]; }")
        assert style[0] == "grid-template-rows" and style[1] == "0.26s" and "cubic-bezier(0.22, 1, 0.36, 1)" in style[2]
        assert panel.bounding_box()["height"] < 1 and panel.get_attribute("inert") is not None
        assert page.get_attribute("#connect-toggle", "aria-expanded") == "false"
        page.click("#connect-toggle")
        expect(panel).to_have_attribute("data-open", "true")
        deadline, height = time.monotonic() + 5, 0.0
        while time.monotonic() < deadline and height < 150:
            height = panel.bounding_box()["height"]
            time.sleep(0.05)
        assert height >= 150, height
        port = proxy.port
        assert f"ANTHROPIC_BASE_URL=http://127.0.0.1:{port}" in page.inner_text("#snippet-body")
        page.click('.tab[data-target="cursor"]')
        assert f"OPENAI_BASE_URL=http://127.0.0.1:{port}/v1" in page.inner_text("#snippet-body")
        page.click('.tab[data-target="mcp"]')
        assert '"mcp-wrap"' in page.inner_text("#snippet-body") and page.get_attribute('.tab[data-target="mcp"]', "aria-pressed") == "true"
        page.click("#snippet-copy")
        expect(page.locator("#copy-status")).to_have_text("Kopyalandı")
        assert page.evaluate("navigator.clipboard.readText()").replace("\r\n", "\n") == page.inner_text("#snippet-body")
        metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
        assert metrics["sw"] <= metrics["cw"], metrics
        small = page.evaluate(
            """() => [...document.querySelectorAll('button, a[href]')].filter(e => { const r = e.getBoundingClientRect();
                 return r.height > 0 && (r.height < 43.5 || r.width < 43.5); }).map(e => (e.id || e.className) + ' ' + Math.round(e.getBoundingClientRect().height))"""
        )
        assert small == [], small
        page.click("#connect-toggle")
        expect(panel).to_have_attribute("data-open", "false")
        assert seen["console_errors"] == [] and seen["external"] == [], seen
        _shot(page, f"cockpit_{label}_connect")
    finally:
        context.close()


def test_v2_reduced_motion_removes_the_panel_transition(browser, make_proxy):
    proxy = make_proxy()
    context, page, _ = _open(browser, proxy, VIEWPORTS["mobile-390x844"], reduced_motion="reduce")
    try:
        assert page.evaluate("getComputedStyle(document.getElementById('connect-panel')).transitionDuration") == "0s"
    finally:
        context.close()


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_v3_file_airlock_and_siem_cards_work_in_a_real_browser(browser, make_proxy, label, tmp_path):
    proxy = make_proxy(policy=PolicyRules.from_dict({"allowed_upstream_hosts": ["127.0.0.1"], "agent_quotas": {"*": {"max_requests_per_hour": 1000}}}))
    for action, counts in (("TOOL_POISONING", {"IDPI": 2}), ("TOOL_POISONING", {"IDPI": 1}), ("MCP_RUG_PULL_DETECTED", {}), ("EXFIL_BEACON", {"EXFIL": 3})):
        proxy.app.ledger.append(session_id="mcp1", provider="mcp_files__list__s2c", mode="REDACT_FORWARD", counts=counts, action=action)
    context, page, seen = _open(browser, proxy, VIEWPORTS[label], accept_downloads=True)
    try:
        expect(page.locator("#stat-poison")).to_have_text("2", timeout=15000)
        expect(page.locator("#stat-rug")).to_have_text("1")
        expect(page.locator("#stat-beacon")).to_have_text("3")
        expect(page.locator("#allowlist-summary")).to_contain_text("AÇIK: 127.0.0.1")
        expect(page.locator("#allowlist-summary")).to_contain_text("ajan kotası: 1")
        assert page.evaluate("getComputedStyle(document.querySelector('#stat-poison')).fontVariantNumeric").find("tabular-nums") >= 0

        panel_style = page.locator("#airlock-result").evaluate("e => { const s = getComputedStyle(e); return [s.transitionDuration, s.transitionTimingFunction]; }")
        assert panel_style[0] == "0.26s" and "cubic-bezier(0.22, 1, 0.36, 1)" in panel_style[1]
        assert page.locator("#airlock-result").bounding_box()["height"] < 1 and page.get_attribute("#airlock-result", "inert") is not None
        assert page.locator("#drop-zone").bounding_box()["height"] >= 44

        note = tmp_path / "note.txt"
        note.write_text(PROMPT, encoding="utf-8")
        page.set_input_files("#airlock-file", str(note))
        expect(page.locator("#airlock-result")).to_have_attribute("data-open", "true", timeout=15000)
        expect(page.locator("#airlock-status")).to_contain_text("maskelendi")
        assert "IBAN" in page.inner_text("#airlock-counts") and "EMAIL" in page.inner_text("#airlock-counts")
        with page.expect_download() as masked_txt:
            page.click("#airlock-download")
        saved = tmp_path / "masked.txt"
        masked_txt.value.save_as(str(saved))
        text = saved.read_text(encoding="utf-8")
        assert masked_txt.value.suggested_filename == "maskeli_note.txt" and "«VG:IBAN:01»" in text and not [v for v in SECRETS.values() if v in text]

        report = tmp_path / "report.docx"
        report.write_bytes(_docx())
        page.set_input_files("#airlock-file", str(report))
        expect(page.locator("#airlock-status")).to_contain_text("report.docx", timeout=15000)
        with page.expect_download() as masked_docx:
            page.click("#airlock-download")
        saved_docx = tmp_path / "masked.docx"
        masked_docx.value.save_as(str(saved_docx))
        import zipfile

        with zipfile.ZipFile(saved_docx) as archive:
            assert archive.testzip() is None and not [v for v in SECRETS.values() if v.encode() in archive.read("word/document.xml")]

        bad = tmp_path / "tool.exe"
        bad.write_bytes(b"MZ")
        page.set_input_files("#airlock-file", str(bad))
        expect(page.locator("#airlock-status")).to_contain_text("415", timeout=15000)

        for button, fmt, prefix in (("#siem-ocsf", "ocsf", '{"activity_id"'), ("#siem-cef", "cef", "CEF:0|VeritasGate|VeritasGate|3.0|")):
            with page.expect_response(lambda r, f=fmt: f"/api/export-siem?format={f}" in r.url) as answer, page.expect_download() as download:
                page.click(button)
            assert answer.value.status == 200
            exported = tmp_path / f"siem.{fmt}"
            download.value.save_as(str(exported))
            body = exported.read_text(encoding="utf-8")
            assert body.startswith(prefix) and not [v for v in SECRETS.values() if v in body]
            if fmt == "ocsf":
                events = [json.loads(line) for line in body.splitlines()]
                assert all(e["metadata"]["version"] == "1.9.0" and e["class_uid"] == 2004 for e in events)

        metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
        assert metrics["sw"] <= metrics["cw"], metrics
        offenders = page.evaluate(
            """() => [...document.querySelectorAll('body *')].filter(e => { const r = e.getBoundingClientRect();
                 return r.width > 0 && (r.right > document.documentElement.clientWidth + 1 || r.left < -1); }).map(e => e.tagName + '#' + e.id)"""
        )
        assert offenders == []
        small = page.evaluate(
            """() => [...document.querySelectorAll('button, a[href], input')].filter(e => { const r = e.getBoundingClientRect();
                 return r.height > 0 && (r.height < 43.5 || r.width < 43.5); }).map(e => (e.id || e.className) + ' ' + Math.round(e.getBoundingClientRect().height))"""
        )
        assert small == [], small
        assert seen["page_errors"] == [] and seen["external"] == [], seen
        assert [m for m in seen["console_errors"] if "415" not in m] == [], seen["console_errors"]  # the deliberate .exe upload is the only expected failed request
        _shot(page, f"cockpit_{label}_v3")
    finally:
        context.close()


def test_v3_reduced_motion_removes_the_airlock_transition(browser, make_proxy):
    proxy = make_proxy()
    context, page, _ = _open(browser, proxy, VIEWPORTS["mobile-390x844"], reduced_motion="reduce")
    try:
        assert page.evaluate("getComputedStyle(document.getElementById('airlock-result')).transitionDuration") == "0s"
        assert page.evaluate("getComputedStyle(document.getElementById('drop-zone')).transitionDuration") == "0s"
    finally:
        context.close()
