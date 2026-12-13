"""v3.9.0: the v3.8.3 caveat, closed. The REAL chunk-free base64 routine from web/app.js runs in Chromium on a real 5 MB payload (binary edge bytes + UTF-8 text),
and the real upload endpoint takes the same 5 MB through the cockpit UI; an over-limit body is refused with a clean 413 and no traceback."""
from __future__ import annotations

import base64
import hashlib
import json
import re
from pathlib import Path

import pytest
from playwright.sync_api import expect, sync_playwright

APP_JS = Path(__file__).resolve().parents[1] / "veritas_gate" / "web" / "app.js"
FIVE_MB = 5 * 1024 * 1024
LATENCY_BOUND_MS = 20_000


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        engine = pw.chromium.launch()
        yield engine
        engine.close()


def _real_routines() -> str:
    """The exact source text of toBase64 + fromBase64 as shipped in app.js (nothing re-implemented here)."""
    source = APP_JS.read_text(encoding="utf-8")
    match = re.search(r"  function toBase64\(bytes\) \{.*?\n  \}\n  function fromBase64\(text\) \{.*?\n  \}\n", source, re.DOTALL)
    assert match is not None, "toBase64/fromBase64 not found in app.js"
    return match.group(0)


def _edge_payload() -> bytes:
    """Exactly 5 MiB: every byte value, long 0x00 and 0xFF runs, and multi-byte UTF-8 text."""
    text = ("Türkçe karakterler: ğüşiöç ĞÜŞİÖÇ — € ✓ 日本語\n" * 4000).encode("utf-8")
    block = bytes(range(256)) * 64 + b"\x00" * 4096 + b"\xff" * 4096
    payload = bytearray()
    while len(payload) < FIVE_MB:
        payload += block + text
    return bytes(payload[:FIVE_MB])


def test_the_real_app_js_base64_routine_round_trips_5_mb_without_stack_overflow(browser, make_proxy):
    proxy = make_proxy()
    payload = _edge_payload()
    assert len(payload) == FIVE_MB and b"\x00" in payload and b"\xff" in payload
    context = browser.new_context()
    page = context.new_page()
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
    page.goto(f"http://127.0.0.1:{proxy.port}/")
    expect(page.locator("#health")).to_have_attribute("data-state", "ok", timeout=15000)
    script = (
        "async (b64) => {\n"
        + _real_routines()
        + """
        const raw = atob(b64);
        const bytes = new Uint8Array(raw.length);
        for (let i = 0; i < raw.length; i += 1) bytes[i] = raw.charCodeAt(i);
        const started = performance.now();
        const encoded = toBase64(bytes);
        const encodeMs = performance.now() - started;
        const back = fromBase64(encoded);
        const digest = await crypto.subtle.digest("SHA-256", back);
        const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
        return { inputLength: bytes.length, sameEncoding: encoded === b64, backLength: back.length, sha256: hex, encodeMs: encodeMs, totalMs: performance.now() - started };
        }"""
    )
    result = page.evaluate(script, base64.b64encode(payload).decode("ascii"))
    context.close()
    assert errors == []
    assert result["inputLength"] == FIVE_MB and result["backLength"] == FIVE_MB
    assert result["sameEncoding"] is True                                    # byte-identical to Python's RFC 4648 encoding
    assert result["sha256"] == hashlib.sha256(payload).hexdigest()           # exact round trip, 0x00/0xFF included
    assert result["totalMs"] < LATENCY_BOUND_MS, result


def test_a_real_5_mb_text_file_goes_through_the_cockpit_upload_and_back_byte_exact(browser, make_proxy):
    proxy = make_proxy()
    line = "Toplantı notu: rapor hazır, sürüm 1.1.2, tutar 12.500 TL — ğüşiöç ĞÜŞİÖÇ ✓\n".encode()
    content = (line * (FIVE_MB // len(line) + 1))[:FIVE_MB]
    while True:                                                              # cut on a UTF-8 boundary so the file stays valid text of exactly 5 MiB
        try:
            content.decode("utf-8")
            break
        except UnicodeDecodeError:
            content = content[:-1] + b" "
    assert len(content) == FIVE_MB
    context = browser.new_context(accept_downloads=True)
    page = context.new_page()
    errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda msg: errors.append(msg.text) if msg.type == "error" else None)
    page.goto(f"http://127.0.0.1:{proxy.port}/")
    expect(page.locator("#health")).to_have_attribute("data-state", "ok", timeout=15000)
    page.set_input_files("#airlock-file", files=[{"name": "buyuk.txt", "mimeType": "text/plain", "buffer": content}])
    expect(page.locator("#airlock-status")).to_contain_text("değer maskelendi", timeout=60000)
    with page.expect_download() as info:
        page.click("#airlock-download")
    saved = Path(info.value.path())
    assert hashlib.sha256(saved.read_bytes()).hexdigest() == hashlib.sha256(content).hexdigest()   # no PII in it: the masked file is the same bytes
    context.close()
    assert errors == []


def test_binary_edge_bytes_in_a_text_file_and_oversize_bodies_are_clean_refusals(make_proxy):
    proxy = make_proxy()
    binary = _edge_payload()                                                 # 0x00/0xFF bytes in a .txt: not valid UTF-8
    status, _headers, body = proxy.request("POST", "/api/sanitize-file", {"filename": "ikili.txt", "content_base64": base64.b64encode(binary).decode("ascii")})
    assert status in (415, 422), status
    assert b"Traceback" not in body and b"File \"" not in body
    assert "error" in json.loads(body)
    huge = base64.b64encode(b"A" * (7 * 1024 * 1024)).decode("ascii")        # ~9.3 MB of base64: over the 7 MB request limit
    status, _headers, body = proxy.request("POST", "/api/sanitize-file", {"filename": "dev.txt", "content_base64": huge})
    assert status == 413
    assert b"Traceback" not in body and json.loads(body)["error"]["type"] == "FILE_TOO_LARGE"
    status, _headers, body = proxy.request("POST", "/api/sanitize-file", {"filename": "tamam.txt", "content_base64": base64.b64encode(b"merhaba").decode("ascii")})
    assert status == 200 and json.loads(body)["kind"]                         # the proxy still serves after the refusals
