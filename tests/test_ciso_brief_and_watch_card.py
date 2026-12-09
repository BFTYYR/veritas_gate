"""CISO A4 brief (static rules + real Chromium, print fits one sheet) and the cockpit's clipboard watchdog card at phone and desktop size.

Playwright checks use the DOM, getBoundingClientRect, getComputedStyle, console and network records; screenshots are only saved to disk.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright

from tests.conftest import SECRETS
from tests.test_v32_watchdog_and_setup_env import RAW, MemoryPort
from tools import build_ciso_brief, build_site

PROOF = Path(__file__).resolve().parents[1] / "artifacts" / "veritas_ui_proof"
VIEWPORTS = {"mobile-390x844": (390, 844), "desktop-1440x900": (1440, 900)}
FAKE = {"requests": 500, "entities_masked": 1500, "round_trip_mismatches": 0, "ledger_chain_ok": True, "throughput_req_per_s": 1983.5, "environment": {"python": "3.12.0"},
        "latency_ms": {k: {"p50": 0.1, "p95": 0.2, "p99": 0.3} for k in ("tokenize", "detokenize", "ledger_append")} | {"total_per_request": {"p50": 0.478, "p95": 0.6, "p99": 0.899}}}


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        engine = pw.chromium.launch()
        yield engine
        engine.close()


@pytest.fixture(scope="module")
def site(tmp_path_factory):
    out = tmp_path_factory.mktemp("site") / "index.html"
    build_site.build(out, requests=60)
    return out.parent


def _watch(page, seen) -> None:
    page.on("console", lambda msg: seen["console_errors"].append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda exc: seen["console_errors"].append(str(exc)))
    page.on("request", lambda request: seen["external"].append(request.url) if not request.url.startswith(("file:", "data:", "about:", "http://127.0.0.1")) else None)


# ---------------------------------------------------------------------------------------------- static rules
def test_brief_renders_the_measured_numbers_and_obeys_the_hard_rules(tmp_path):
    page = build_ciso_brief.render(FAKE)
    assert "0.478 ms" in page and "0.899 ms" in page and "1983.5 istek/sn" in page
    assert "geçerli" in page and "0 hata" in page
    for banned in ("<script", "style=\"", "innerHTML", "href=\"http", "src=\"http", "url(", "@import", "href=\"#\"", "@@"):
        assert banned not in page, banned
    for needed in ("CVE-2026-30623", "OCSF 1.9.0", "CEF", "DPAPI", "SHA-256", "KVKK", "ISO 42001", "setup-env --apply", "setup-env --revert", "127.0.0.1"):
        assert needed in page, needed
    assert "BOZUK" in build_ciso_brief.render({**FAKE, "ledger_chain_ok": False})


def test_site_build_also_writes_the_brief_and_links_it_without_a_dead_link(site):
    index, brief = (site / "index.html").read_text(encoding="utf-8"), site / "ciso-brief.html"
    assert brief.is_file() and 'href="ciso-brief.html"' in index and "CISO Teknik Föyü (A4)" in index and 'href="#"' not in index


# ---------------------------------------------------------------------------------------------- real browser
@pytest.mark.parametrize("label", list(VIEWPORTS))
@pytest.mark.parametrize("name", ["ciso-brief.html", "index.html"])
def test_brief_and_showcase_have_no_overflow_no_console_error_no_external_request(browser, site, label, name):
    width, height = VIEWPORTS[label]
    context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1)
    page, seen = context.new_page(), {"console_errors": [], "external": []}
    _watch(page, seen)
    try:
        page.goto((site / name).as_uri())
        metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
        assert metrics["sw"] <= metrics["cw"], metrics
        offenders = page.evaluate("""() => [...document.querySelectorAll('body *')].filter(e => { const r = e.getBoundingClientRect();
            return r.width > 0 && (r.right > document.documentElement.clientWidth + 1 || r.left < -1); }).map(e => e.tagName + '.' + e.className)""")
        assert offenders == []
        small = page.evaluate("""() => [...document.querySelectorAll('a[href], button, input, textarea')].filter(e => { const r = e.getBoundingClientRect();
            return r.height > 0 && (r.height < 43.5 || r.width < 43.5) && e.tagName !== 'TEXTAREA'; }).map(e => e.className + ' ' + Math.round(e.getBoundingClientRect().height))""")
        assert small == [], small
        assert page.evaluate("document.querySelectorAll('[style]').length") == 0
        assert page.evaluate("getComputedStyle(document.body).fontVariantNumeric").find("tabular-nums") >= 0
        assert seen["console_errors"] == [] and seen["external"] == [], seen
        PROOF.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(PROOF / f"v32_{name.split('.')[0]}_{label}.png"), full_page=True)
    finally:
        context.close()


def test_brief_prints_on_exactly_one_a4_sheet(browser, site):
    context = browser.new_context(viewport={"width": 794, "height": 1123})
    page = context.new_page()
    try:
        page.goto((site / "ciso-brief.html").as_uri())
        page.emulate_media(media="print")
        assert page.evaluate("document.querySelectorAll('.cta').length && getComputedStyle(document.querySelector('.cta')).display") == "none"
        pdf = page.pdf(format="A4", prefer_css_page_size=True, print_background=False)
        pages = len(re.findall(rb"/Type\s*/Page(?![a-z])", pdf))
        assert pages == 1, f"the brief prints on {pages} sheets"
    finally:
        context.close()


# ---------------------------------------------------------------------------------------------- cockpit watchdog card
@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_cockpit_watch_card_toggles_counts_and_stays_touch_friendly(browser, make_proxy, tmp_path, label):
    proxy = make_proxy()
    port = MemoryPort()
    proxy.app.watch_port_factory = lambda: port
    proxy.app.watch_vault_dir = tmp_path / "vaults"
    width, height = VIEWPORTS[label]
    context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1)
    page, seen = context.new_page(), {"console_errors": [], "external": []}
    _watch(page, seen)
    try:
        page.goto(f"http://127.0.0.1:{proxy.port}/")
        expect(page.locator("#health")).to_have_attribute("data-state", "ok", timeout=15000)
        expect(page.locator('.wmode[data-watch="off"]')).to_have_attribute("aria-pressed", "true")
        boxes = page.evaluate("[...document.querySelectorAll('.wmode')].map(e => { const r = e.getBoundingClientRect(); return [r.width, r.height]; })")
        assert len(boxes) == 3 and all(w >= 44 and h >= 44 for w, h in boxes), boxes
        assert page.evaluate("getComputedStyle(document.querySelector('#watch-count')).fontVariantNumeric").find("tabular-nums") >= 0
        page.locator('.wmode[data-watch="AUTO_MASK"]').click()
        expect(page.locator('.wmode[data-watch="AUTO_MASK"]')).to_have_attribute("aria-pressed", "true")
        port.text = RAW
        expect(page.locator("#watch-count")).to_have_text("1", timeout=12000)
        assert all(value not in port.text for value in (SECRETS["iban"], SECRETS["apikey"], SECRETS["phone"])) and "«VG:" in port.text
        assert all(value not in page.content() for value in (SECRETS["iban"], SECRETS["apikey"]))
        metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
        assert metrics["sw"] <= metrics["cw"], metrics
        assert page.evaluate("document.querySelectorAll('[style]').length") == 0
        page.locator('.wmode[data-watch="off"]').click()
        expect(page.locator('.wmode[data-watch="off"]')).to_have_attribute("aria-pressed", "true")
        assert seen["console_errors"] == [] and seen["external"] == [], seen
        PROOF.mkdir(parents=True, exist_ok=True)
        page.screenshot(path=str(PROOF / f"v32_cockpit_watch_{label}.png"), full_page=True)
    finally:
        context.close()
