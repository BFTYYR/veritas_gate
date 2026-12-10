"""v3.4 enterprise detectors: SOURCE_CODE, CONTRACT_CLAUSE, AMOUNT, REF.

Clean everyday messages must give zero hits; real samples must be caught in enforce, audit-only and fpe (streaming too); amounts and
reference codes come back byte for byte; the audit database, its WAL and the A4 page hold no raw value. No screenshot is written or opened.
"""
from __future__ import annotations

import json
import re
import sqlite3
import time
from datetime import UTC, datetime, timedelta

import pytest
from playwright.sync_api import sync_playwright

from veritas_gate.audit import shadow_report
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.audit.compliance_report import percentile
from veritas_gate.engine.detectors import ENTERPRISE_RISK_KINDS, detect
from veritas_gate.engine.fpe_bridge import FpeSession
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, scan_text, tokenize_text

NEW_KINDS = {"SOURCE_CODE", "CONTRACT_CLAUSE", "AMOUNT", "REF"}
LATER = datetime.now(UTC) + timedelta(minutes=5)

CLEAN = [
    "Saat 14:30'da toplantı var",
    "2026 hedeflerini konuşalım",
    "Proje 3 günde biter",
    "Toplantı odası B-2",
    "Please review the Q3 roadmap before Friday",
    "Let's sync at 3pm tomorrow, room 12 on the 5th floor",
    "Yarın sabah 09:00'da görüşelim, 250 kişi katılacak",
    "Version 1.1.2 is released, build 4821 passed in 12.5 s",
    "Can you select the best option from the list?",
    "Sözleşmeyi yarın konuşuruz",
    "NDA imzalandı mı?",
    "Madde 5'e göre ilerleyelim",
    "Sprint 2026-W12 planlaması perşembe, hedef 40 puan",
    "Tutarı yarın söylerim, fiyat teklifini hazırla",
    "Please update the function name to something clearer and import the notes",
]

CODE_PY = "def charge(customer, total):\n    ledger = open_ledger(customer)\n    return ledger.post(total)\n"
CODE_SQL = "SELECT id, email FROM customers WHERE balance > 1000;"
CODE_DOCKER = 'FROM python:3.12-slim\nRUN pip install flask\nCOPY . /app\nCMD ["python", "app.py"]'
CODE_YAML = "database:\n  host: db.internal\n  " + "pass" + "word: " + "Ornek" + "Deger2026" + "\n  port: 5432\n"
CODE_FENCE = "Bak:\n```\nx = compute()\nprint(x)\nstore(x)\n```\n"
CONTRACT = (
    "GİZLİLİK SÖZLEŞMESİ\nİşbu sözleşme Taraflar arasında akdedilmiştir. Taraf 1: Örnek Yazılım A.Ş., Vergi No: 1234567890, "
    "Ticaret Sicil No: 445566. İhlal halinde cezai şart olarak ödenecek bedel yazıyla belirtilmiştir."
)
CONTRACT_EN = "This Agreement is a non-disclosure agreement between the parties. Liquidated damages apply on any breach of confidentiality."
AMOUNTS = ["125.000,00 TL", "₺85.400", "$49,500", "EUR 18.400", "USD 12,000.50"]
REFS = ["FTR-2026-004812", "GIB2026000012345", "SZL-2026-091", "INV-2026-8841"]


def _kinds(text: str) -> set[str]:
    return {item.kind for item in detect(text, enterprise_kinds=True)} & NEW_KINDS


# ------------------------------------------------------------------------------------------------ false positives
@pytest.mark.parametrize("message", CLEAN)
def test_clean_everyday_messages_give_zero_hits_and_stay_byte_identical(message):
    assert detect(message, enterprise_kinds=True) == []
    for mode in ("token", "fpe"):
        assert tokenize_text(message, SessionVault(mode), enterprise_kinds=True).text == message


def test_the_enterprise_kinds_are_off_unless_asked_for():
    text = CODE_PY + " tutar " + AMOUNTS[0] + " " + REFS[0]
    assert _kinds(text) == NEW_KINDS - {"CONTRACT_CLAUSE"}
    assert {item.kind for item in detect(text)} & NEW_KINDS == set()


# ------------------------------------------------------------------------------------------------ detection
@pytest.mark.parametrize(("kind", "sample"), [
    ("SOURCE_CODE", CODE_PY), ("SOURCE_CODE", CODE_SQL), ("SOURCE_CODE", CODE_DOCKER), ("SOURCE_CODE", CODE_YAML),
    ("SOURCE_CODE", CODE_FENCE), ("CONTRACT_CLAUSE", CONTRACT), ("CONTRACT_CLAUSE", CONTRACT_EN),
    *[("AMOUNT", f"Tutar {value} olarak ödendi") for value in AMOUNTS],
    *[("REF", f"Belge no {value} onaylandı") for value in REFS],
])
def test_real_samples_are_caught(kind, sample):
    assert kind in _kinds(sample)


def test_amount_and_ref_values_are_cut_exactly():
    found = {item.value for item in detect("A 125.000,00 TL, B ₺85.400, C $49,500, D EUR 18.400, E USD 12,000.50 FTR-2026-004812", enterprise_kinds=True)}
    assert {"125.000,00 TL", "₺85.400", "$49,500", "EUR 18.400", "USD 12,000.50", "FTR-2026-004812"} <= found


def test_a_block_is_cut_around_a_secret_it_contains_and_the_secret_is_detected_on_its_own():
    iban = "TR330006100519786457841326"
    text = CONTRACT + f"\nBanka hesabı: {iban}\n" + "Madde 7 gereği taraflar yetkili mahkemeyi kabul eder ve cezai şart uygulanır."
    found = detect(text, enterprise_kinds=True)
    assert any(item.kind == "IBAN" and item.value == iban for item in found)
    blocks = [item for item in found if item.kind == "CONTRACT_CLAUSE"]
    assert blocks and all(item.end <= text.index(iban) or item.start >= text.index(iban) + len(iban) for item in blocks)
    assert iban not in "".join(item.value for item in blocks)


def test_block_value_is_the_original_text_not_the_folded_copy():
    code = "def f(x):\n    return x + 1\n"  # a no-break space inside the block
    vault = SessionVault("token")
    result = tokenize_text(code, vault, enterprise_kinds=True)
    assert "def f" not in result.text and detokenize_text(result.text, vault) == code


def test_hostile_long_inputs_stay_linear():
    started = time.perf_counter()
    for text in ("1" * 200_000, "1." * 100_000 + " TL", "A" * 200_000 + "-2026-", "```\n" * 40_000, "\n".join(["x = y;"] * 20_000)):
        detect(text, enterprise_kinds=True)
    assert time.perf_counter() - started < 20


# ------------------------------------------------------------------------------------------------ FPE round trip
@pytest.mark.parametrize("kind", ["AMOUNT", "REF"])
def test_fpe_session_protects_amounts_and_references_and_restores_them(kind):
    session = FpeSession()
    values = AMOUNTS if kind == "AMOUNT" else REFS
    fakes = [session.protect(kind, value) for value in values]
    for value, fake in zip(values, fakes, strict=True):
        assert fake and fake != value and len(fake) == len(value)
        assert [c for c in fake if not c.isalnum()] == [c for c in value if not c.isalnum()]  # separators and currency marks stay
        assert session.real_value(fake) == value
    assert session.restore_text(" ; ".join(fakes)) == " ; ".join(values)


def test_tokenizer_in_fpe_mode_shapes_amounts_and_refs_and_gives_blocks_a_short_token():
    text = f"Fatura {REFS[0]} tutarı {AMOUNTS[0]} ve {AMOUNTS[2]}.\n{CODE_PY}\n{CONTRACT}"
    vault = SessionVault("fpe")
    result = tokenize_text(text, vault, enterprise_kinds=True)
    assert REFS[0] not in result.text and AMOUNTS[0] not in result.text and "ledger.post" not in result.text and "cezai" not in result.text
    assert re.search(r"[A-Z]{3}-\d{4}-\d{6}", result.text) and re.search(r"\d{3}\.\d{3},\d{2} TL", result.text)
    assert "«VG:SOURCE_CODE:01»" in result.text and "«VG:CONTRACT_CLAUSE:01»" in result.text
    assert detokenize_text(result.text, vault) == text


def test_mask_mode_leaves_amounts_and_refs_alone_but_still_hides_blocks():
    text = f"Fatura {REFS[0]} tutarı {AMOUNTS[0]}.\n{CODE_SQL}"
    vault = SessionVault("token")
    result = tokenize_text(text, vault, enterprise_kinds=True)
    assert REFS[0] in result.text and AMOUNTS[0] in result.text and "customers" not in result.text
    assert scan_text(text, enterprise_kinds=True).counts["AMOUNT"] == 1  # still counted for the audit


# ------------------------------------------------------------------------------------------------ proxy: enforce, fpe, streaming
MIXED = f"Fatura {REFS[0]} tutarı {AMOUNTS[0]}, ek {AMOUNTS[3]} ve {REFS[2]}.\n{CODE_PY}\n{CONTRACT}"
RAW_PIECES = [REFS[0], REFS[2], AMOUNTS[0], AMOUNTS[3], "ledger.post", "open_ledger", "1234567890", "Ticaret Sicil", "cezai şart", "Örnek Yazılım"]


def _body(content: str, **extra) -> dict:
    return {"model": "m", "messages": [{"role": "user", "content": content}], **extra}


def test_fpe_through_the_real_proxy_hides_everything_upstream_and_restores_it_for_the_client(make_proxy, upstream):
    proxy = make_proxy(mode="REDACT_FORWARD", token_mode="fpe")
    status, _h, data = proxy.request("POST", "/v1/chat/completions", _body(MIXED))
    assert status == 200
    wire = upstream.requests[-1]["body"].decode("utf-8")
    assert all(piece not in wire for piece in RAW_PIECES)
    reply = json.loads(data)["choices"][0]["message"]["content"]
    assert reply == "Echo: " + MIXED


def test_fpe_streaming_restores_amounts_refs_and_blocks_chunk_by_chunk(make_proxy, upstream):
    proxy = make_proxy(mode="REDACT_FORWARD", token_mode="fpe")
    status, _h, data = proxy.request("POST", "/v1/chat/completions", _body(MIXED, stream=True))
    assert status == 200
    assert all(piece.encode() not in upstream.requests[-1]["body"] for piece in RAW_PIECES)
    text = "".join((json.loads(line[6:]).get("choices") or [{}])[0].get("delta", {}).get("content") or ""
                   for line in data.decode("utf-8").splitlines() if line.startswith("data: ") and line != "data: [DONE]")
    assert text == "Echo: " + MIXED


def test_enforce_blocks_code_and_contract_but_forwards_amounts_and_refs(make_proxy, upstream):
    proxy = make_proxy(mode="BLOCK_ON_LEAK", token_mode="fpe")
    for sample in (CODE_PY, CONTRACT):
        assert proxy.request("POST", "/v1/chat/completions", _body(sample))[0] == 403
    assert upstream.requests == [] and ENTERPRISE_RISK_KINDS == {"SOURCE_CODE", "CONTRACT_CLAUSE"}
    status, _h, data = proxy.request("POST", "/v1/chat/completions", _body(f"Fatura {REFS[0]} tutarı {AMOUNTS[0]}"))
    wire = upstream.requests[-1]["body"].decode("utf-8")
    assert status == 200 and REFS[0] not in wire and AMOUNTS[0] not in wire
    assert json.loads(data)["choices"][0]["message"]["content"] == f"Echo: Fatura {REFS[0]} tutarı {AMOUNTS[0]}"


# ------------------------------------------------------------------------------------------------ audit-only: zero raw data
def _db_bytes(directory) -> bytes:
    return b"".join(path.read_bytes() for path in sorted(directory.glob("audit_ledger.db*")))


@pytest.fixture
def audit_sink(tmp_path):
    made = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    yield made
    made.close()


def _fill(proxy, audit_sink) -> None:
    for sample in (CODE_PY, CODE_SQL, CONTRACT, f"Fatura {REFS[1]} tutarı {AMOUNTS[1]}"):
        proxy.request("POST", "/v1/chat/completions", _body(sample), {"X-Veritas-Agent": "excel-copilot"})
    audit_sink.flush()


def test_audit_only_counts_the_four_kinds_forwards_untouched_and_stores_no_raw_byte(make_proxy, upstream, audit_sink, tmp_path):
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=audit_sink)
    _fill(proxy, audit_sink)
    assert CODE_PY.encode() in upstream.requests[0]["body"].replace(b"\\n", b"\n")  # passthrough
    page, _seal = shadow_report.render(shadow_report.window_summary(audit_sink.path, days=7, now=LATER))
    blob = _db_bytes(tmp_path) + page.encode("utf-8")
    for piece in ("ledger.post", "customers", "1234567890", "Ticaret Sicil", REFS[1], AMOUNTS[1], "85.400", "cezai", "Ornek" + "Deger"):
        assert piece.encode("utf-8") not in blob, piece
    conn = sqlite3.connect(str(tmp_path / "audit_ledger.db"))
    try:
        rows = conn.execute("SELECT entity_type, severity FROM audit_events").fetchall()
    finally:
        conn.close()
    assert {row[0] for row in rows} == NEW_KINDS
    assert dict(rows)["SOURCE_CODE"] == "high" and dict(rows)["CONTRACT_CLAUSE"] == "high"
    for label in ("Kaynak kod ve sözleşme", "Tutar ve belge referansı", "Kaynak kod bloğu", "Sözleşme maddesi", "Para tutarı", "Belge referans kodu"):
        assert label in page, label


def test_a_sink_without_the_switch_keeps_the_v33_behaviour(make_proxy, tmp_path):
    plain = AuditSink(tmp_path / "audit_ledger.db")
    try:
        make_proxy(mode="AUDIT_ONLY", audit_sink=plain).request("POST", "/v1/chat/completions", _body(CODE_PY))
        plain.flush()
        summary = shadow_report.window_summary(plain.path, days=7, now=LATER)
    finally:
        plain.close()
    assert summary["totals"]["leaks"] == 0


# ------------------------------------------------------------------------------------------------ cockpit, A4 page, latency
VIEWPORTS = {"mobile-390x844": (390, 844), "desktop-1440x900": (1440, 900)}


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        engine = pw.chromium.launch()
        yield engine
        engine.close()


@pytest.mark.parametrize("label", list(VIEWPORTS))
def test_cockpit_card_and_a4_report_show_the_new_classes_without_overflow_console_error_or_external_request(
        browser, make_proxy, audit_sink, tmp_path, label):
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=audit_sink, token_mode="fpe")
    _fill(proxy, audit_sink)
    out, _seal = shadow_report.build(audit_sink.path, tmp_path / "rapor.html", now=LATER)
    width, height = VIEWPORTS[label]
    context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1)
    page, seen = context.new_page(), {"console_errors": [], "external": []}
    page.on("console", lambda msg: seen["console_errors"].append(msg.text) if msg.type == "error" else None)
    page.on("request", lambda req: seen["external"].append(req.url) if not req.url.startswith(("file:", "data:", "about:", "http://127.0.0.1")) else None)
    try:
        for url in (f"http://127.0.0.1:{proxy.port}/", out.as_uri()):
            page.goto(url)
            page.wait_for_load_state("load")
            metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
            assert metrics["sw"] <= metrics["cw"], (url, metrics)
        text = page.inner_text("body")
        for label_text in ("Kaynak kod bloğu", "Sözleşme maddesi", "Para tutarı", "Belge referans kodu"):
            assert label_text in text
        page.goto(f"http://127.0.0.1:{proxy.port}/")
        facts = page.inner_text(".facts")
        assert "12/12 dedektör" in facts and all(word in facts for word in ("kaynak kod", "sözleşme", "tutar", "referans"))
        assert seen["console_errors"] == [] and seen["external"] == [], seen
    finally:
        context.close()


def test_proxy_path_latency_p50_stays_under_one_and_a_half_ms_over_500_requests():
    messages = [MIXED, f"Fatura {REFS[1]} tutarı {AMOUNTS[1]}, kod {CODE_SQL}", "Merhaba, toplantı 14:30'da, oda B-2, hedef 2026.", CODE_YAML]
    samples = []
    for index in range(500):
        vault, text = SessionVault("fpe"), messages[index % len(messages)]
        started = time.perf_counter_ns()
        result = tokenize_text(text, vault, enterprise_kinds=True)
        restored = detokenize_text(result.text, vault)
        samples.append((time.perf_counter_ns() - started) / 1e6)
        assert restored == text
    p50, p99 = percentile(samples, 50), percentile(samples, 99)
    assert p50 < 1.5, (p50, p99)
