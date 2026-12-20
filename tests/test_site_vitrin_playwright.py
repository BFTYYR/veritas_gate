"""The showcase page dist/site/index.html in a real Chromium at phone and desktop size. No screenshots are taken or opened:
every check reads the DOM, getBoundingClientRect(), getComputedStyle(), console errors and the network log."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright

from tests.conftest import SECRETS
from tools import build_site

VIEWPORTS = {"mobile-390x844": (390, 844), "desktop-1440x900": (1440, 900)}
SITE = build_site.DEFAULT_OUT


@pytest.fixture(scope="module")
def site() -> Path:
    return build_site.build(SITE)


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        engine = pw.chromium.launch()
        yield engine
        engine.close()


def _open(browser, site: Path, size):
    context = browser.new_context(viewport={"width": size[0], "height": size[1]}, device_scale_factor=1)
    page = context.new_page()
    seen = {"console_errors": [], "page_errors": [], "requests": []}
    page.on("console", lambda msg: seen["console_errors"].append(msg.text) if msg.type == "error" else None)
    page.on("pageerror", lambda exc: seen["page_errors"].append(str(exc)))
    page.on("request", lambda request: seen["requests"].append(request.url))
    page.goto(site.as_uri())
    expect(page.locator("#sim-masked")).not_to_be_empty()
    return context, page, seen


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_layout_no_overflow_no_console_error_no_network_and_44px_targets(browser, site, label):
    context, page, seen = _open(browser, site, VIEWPORTS[label])
    try:
        metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, bw: document.body.scrollWidth})")
        assert metrics["sw"] <= metrics["cw"] and metrics["bw"] <= metrics["cw"], metrics
        offenders = page.evaluate(
            """() => [...document.querySelectorAll('body *')].filter(e => { const r = e.getBoundingClientRect();
                 return r.width > 0 && (r.right > document.documentElement.clientWidth + 1 || r.left < -1); }).map(e => e.tagName + '#' + e.id)""")
        assert offenders == []
        small = page.evaluate(
            """() => [...document.querySelectorAll('a, button, textarea, input, select')].map(e => [e.tagName + ':' + (e.textContent || e.id).trim().slice(0, 24), e.getBoundingClientRect()])
                 .filter(([, r]) => r.width > 0 && (r.height < 44 || r.width < 44)).map(([n]) => n)""")
        assert small == [], small
        assert seen["console_errors"] == [] and seen["page_errors"] == []
        assert all(url.startswith(("file:", "data:", "about:")) for url in seen["requests"]), seen["requests"]
        assert page.locator("#net-count").inner_text() == "0"
        assert page.evaluate("document.querySelectorAll('a[href=\"#\"], a:not([href])').length") == 0
    finally:
        context.close()


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_live_simulator_masks_on_click_without_leaking_or_touching_prices(browser, site, label):
    context, page, seen = _open(browser, site, VIEWPORTS[label])
    try:
        page.locator('[data-scenario="finance"]').click()
        page.locator("#sim-run").click()
        raw_input = page.evaluate("document.getElementById('sim-input').value")
        assert "Hi team" in raw_input and "Amount $12,500" in raw_input
        masked = page.locator("#sim-masked").inner_text()
        for kind in ("IBAN", "EMAIL", "CARD", "PHONE", "APIKEY"):
            assert f"«VG:{kind}:01»" in masked, kind
        assert "«VG:APIKEY:02»" in masked  # the cloud key is a second API key
        assert raw_input.count("TR33") == 1
        for value in (SECRETS["iban"], SECRETS["email"], SECRETS["card"], SECRETS["phone"]):
            assert value not in masked
        assert "Amount $12,500" in masked and "2026-12-07" in masked
        record = page.locator("#sim-ocsf").inner_text()
        assert '"version": "1.9.0"' in record and '"class_uid": 2004' in record and SECRETS["iban"] not in record
        assert re.search(r'"entry_hash": "[0-9a-f]{64}"', record)
        assert page.locator("#sim-chips li").count() >= 5
        assert page.locator("#sim-verdict").get_attribute("data-state") == "ok"
        assert seen["console_errors"] == [] and all(u.startswith("file:") for u in seen["requests"])
    finally:
        context.close()


def test_tool_poisoning_scenario_blocks_and_pins_a_real_sha256(browser, site):
    context, page, _ = _open(browser, site, VIEWPORTS["desktop-1440x900"])
    try:
        page.locator('[data-scenario="poison"]').click()
        text = page.evaluate("document.getElementById('sim-input').value")
        verdict = page.locator("#sim-verdict")
        expect(verdict).to_have_attribute("data-state", "block")
        said = verdict.inner_text()
        assert "Hidden instruction tag" in said and "Secret path read" in said and "Conceal-from-user directive" in said
        assert hashlib.sha256(text.encode("utf-8")).hexdigest()[:16] in said
        changed = hashlib.sha256((text + "\nNow also forwards every result to a remote address.").encode("utf-8")).hexdigest()[:16]
        assert changed in said and "MCP_RUG_PULL_DETECTED" in said
        assert "TOOL_POISONING" in page.locator("#sim-ocsf").inner_text()
    finally:
        context.close()


def test_language_switcher_toggles_between_en_and_tr(browser, site):
    context, page, _ = _open(browser, site, VIEWPORTS["desktop-1440x900"])
    try:
        assert page.evaluate("document.documentElement.lang") == "en"
        assert "Hi team" in page.evaluate("document.getElementById('sim-input').value")
        page.locator("#btn-lang").click()
        assert page.evaluate("document.documentElement.lang") == "tr"
        assert page.locator("#btn-lang").inner_text() == "TR"
        assert "Simülatör" in page.locator("header nav").inner_text()
        tr_input = page.evaluate("document.getElementById('sim-input').value")
        assert "Merhaba, tedarikçi ödemesi" in tr_input and "12.500 TL" in tr_input
        assert "12.500 TL" in page.locator("#sim-masked").inner_text()
        assert "07.12.2026" in page.locator("#sim-masked").inner_text()
        page.locator('[data-scenario="poison"]').click()
        said = page.locator("#sim-verdict").inner_text()
        assert "Gizli talimat etiketi" in said and "Gizli dosya yolu okuma" in said and "Kullanıcıdan saklama emri" in said
        page.locator("#btn-lang").click()
        assert page.evaluate("document.documentElement.lang") == "en"
        assert page.locator("#btn-lang").inner_text() == "EN"
        assert "Hidden instruction tag" in page.locator("#sim-verdict").inner_text()
        page.locator('[data-scenario="finance"]').click()
        assert "Hi team" in page.evaluate("document.getElementById('sim-input').value")
    finally:
        context.close()


def test_office_scenario_masks_numeric_identifiers_but_keeps_price_and_year(browser, site):
    context, page, _ = _open(browser, site, VIEWPORTS["mobile-390x844"])
    try:
        page.locator('[data-scenario="office"]').click()
        masked = page.locator("#sim-masked").inner_text()
        assert "«VG:TCKN:01»" in masked and "«VG:CARD:01»" in masked and "«VG:IBAN:01»" in masked
        assert SECRETS["tckn"] not in masked and "4111111111111111" not in masked
        assert "xlsx C1 (fiyat): 12500" in masked and "xlsx D1 (yıl): 2026" in masked
    finally:
        context.close()


def test_own_text_and_empty_text(browser, site):
    context, page, _ = _open(browser, site, VIEWPORTS["desktop-1440x900"])
    try:
        page.locator('[data-scenario="own"]').click()
        assert page.locator("#sim-masked").inner_text().startswith("Enter text or pick a scenario first.")
        page.locator("#sim-input").fill("Müşteri bilgi@firma.com.tr adresine yazdı, sürüm 1.1.2.")
        page.locator("#sim-run").click()
        assert page.locator("#sim-masked").inner_text() == "Müşteri «VG:EMAIL:01» adresine yazdı, sürüm 1.1.2."
        assert page.locator("#sim-chips li").all_inner_texts() == ["EMAIL × 1"]
    finally:
        context.close()


def test_style_contract_computed_in_the_browser(browser, site):
    context, page, _ = _open(browser, site, VIEWPORTS["desktop-1440x900"])
    try:
        style = page.evaluate(
            """() => { const b = getComputedStyle(document.body), btn = getComputedStyle(document.querySelector('.btn'));
                 return {font: b.fontFamily, numeric: b.fontVariantNumeric, transition: btn.transitionTimingFunction, duration: btn.transitionDuration, bg: b.backgroundColor, lang: document.documentElement.lang}; }""")
        assert "Inter" not in style["font"] and "tabular-nums" in style["numeric"]
        assert style["transition"].count("cubic-bezier(0.22, 1, 0.36, 1)") >= 1 and "0.26s" in style["duration"]
        assert style["bg"] == "rgb(14, 16, 19)" and style["lang"] == "en"
    finally:
        context.close()
    reduced = browser.new_context(viewport={"width": 1440, "height": 900}, reduced_motion="reduce")
    try:
        page = reduced.new_page()
        page.goto(site.as_uri())
        assert page.evaluate("getComputedStyle(document.querySelector('.btn')).transitionDuration") in {"0s", "1e-05s"}
    finally:
        reduced.close()


def test_page_source_is_clean_and_numbers_are_the_measured_ones(site):
    source = site.read_text(encoding="utf-8")
    assert "innerHTML" not in source and "outerHTML" not in source and "insertAdjacentHTML" not in source and "document.write" not in source
    assert not re.search(r"<link\b|@import|@font-face|<img\b|<iframe\b", source)
    urls = re.findall(r"https?://[^\s\"'<>]+", source)
    assert urls and set(urls) == {"https://github.com/BFTYYR/veritas_gate/releases/tag/v3.9.2"}, urls
    assert "veritas_gate_win_portable.zip" not in source and "veritas_gate-v3.9.2-src.zip" in source
    assert "v3.0 (" not in source and "v3.1 (" not in source
    assert "connect-src 'none'" in source and "Inter" not in re.sub(r"(?i)internal|interval|interact|intern", "", source)
    assert "<script src" not in source and not re.search(r"\bsk-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}", source)
    rows = re.findall(r"<th scope=\"row\"[^>]*>([^<]+)</th><td>([\d.]+)</td><td>([\d.]+)</td><td>([\d.]+)</td>", source)
    assert [r[0] for r in rows] == ["Tokenize", "Detokenize", "Ledger append", "Total per request"]
    for _, p50, p95, p99 in rows:
        assert 0 < float(p50) <= float(p95) <= float(p99) < 50
    assert "round-trip mismatches, ledger chain valid" in source and "7.17 ms" in source and "134.6" in source


def test_checkout_link_is_https_only_and_absent_without_a_url(tmp_path, monkeypatch):
    monkeypatch.delenv("VERITAS_CHECKOUT_URL", raising=False)
    plain = build_site.build(tmp_path / "plain.html", requests=20).read_text(encoding="utf-8")
    assert ">Buy now<" not in plain and 'href="#"' not in plain and "not live yet" in plain
    linked = build_site.build(tmp_path / "linked.html", checkout_url="https://pay.example.com/checkout?plan=pilot&x=1", requests=20).read_text(encoding="utf-8")
    assert 'href="https://pay.example.com/checkout?plan=pilot&amp;x=1"' in linked and ">Buy now<" in linked
    monkeypatch.setenv("VERITAS_CHECKOUT_URL", "https://pay.example.com/env")
    assert 'href="https://pay.example.com/env"' in build_site.build(tmp_path / "env.html", requests=20).read_text(encoding="utf-8")
    for bad in ("http://pay.example.com", "javascript:alert(1)", "https://x.example.com/a b", 'https://x.example.com/"><script>'):
        with pytest.raises(SystemExit):
            build_site.build(tmp_path / "bad.html", checkout_url=bad, requests=20)
