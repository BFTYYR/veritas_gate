"""The cockpit in a real Chromium at phone and desktop size. Screenshots are the proof files under artifacts/veritas_ui_proof/."""
from __future__ import annotations

from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright

from tests.conftest import PROMPT, SECRETS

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
        if not request.url.startswith((f"http://127.0.0.1:{proxy.port}", "data:", "about:")):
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
    for name in ("cockpit.js", "index.html", "cockpit.css"):
        text = (web / name).read_text(encoding="utf-8")
        assert "innerHTML" not in text and "outerHTML" not in text and "insertAdjacentHTML" not in text and "document.write" not in text, name
        assert "http://" not in text and "https://" not in text and "//cdn" not in text, name
    html = (web / "index.html").read_text(encoding="utf-8")
    assert ("<script>" not in html and 'src="cockpit.js"' in html) or 'src="/cockpit.js"' in html
