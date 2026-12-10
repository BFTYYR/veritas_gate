"""v3.4 cross audit: FPE bijectivity and Unicode digits, split-token SSE restoration, honest audit telemetry, zero-leak error paths.

Every test here was written against the v3.3 code first; the ones that failed there are the defects v3.4 fixes. No screenshot is opened.
"""
from __future__ import annotations

import json
import random
import re
import sqlite3
import threading
from unittest import mock

import pytest

from tests.conftest import PROMPT, SECRETS
from veritas_gate.audit import audit_mode, shadow_report
from veritas_gate.audit.audit_mode import AuditSink, window_summary
from veritas_gate.engine.detectors import detect, iban_valid, tckn_valid
from veritas_gate.engine.fpe_bridge import FpeSession, shares_run
from veritas_gate.engine.stream_detokenizer import StreamDetokenizer
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, tokenize_text
from veritas_gate.proxy import llm_proxy
from veritas_gate.proxy.sse import SSEDetokenizer

RAW_PIECES = [*SECRETS.values(), "ayse.yilmaz", "Ab3dE5gH7jK9", "532 123 45 67", "TR3300061005", "4111 1111"]
BODY = {"model": "m", "messages": [{"role": "user", "content": PROMPT}]}
KEY = b"v34-cross-audit-key-0123456789abc"


# ------------------------------------------------------------------------------------------------ independent value generators
def _iban_check(body: str) -> str:
    digits = "".join(str(int(ch, 36)) for ch in body + "TR00")
    return f"{98 - int(digits) % 97:02d}"


def make_ibans(rng: random.Random, count: int) -> list[str]:
    seen: set[str] = set()
    while len(seen) < count:
        body = "".join(rng.choice("0123456789") for _ in range(22))
        iban = "TR" + _iban_check(body) + body
        seen.add(" ".join(iban[i:i + 4] for i in range(0, 26, 4)) if rng.random() < 0.5 else iban)
    return sorted(seen)


def make_tckns(rng: random.Random, count: int) -> list[str]:
    seen: set[str] = set()
    while len(seen) < count:
        d = [rng.randint(1, 9)] + [rng.randint(0, 9) for _ in range(8)]
        tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
        seen.add("".join(map(str, d)) + str(tenth) + str((sum(d) + tenth) % 10))
    return sorted(seen)


def make_phones(rng: random.Random, count: int) -> list[str]:
    seen: set[str] = set()
    while len(seen) < count:
        digits = [rng.randint(0, 9) for _ in range(9)]
        seen.add("+90 5{}{} {}{}{} {}{} {}{}".format(*digits))
    return sorted(seen)


# ------------------------------------------------------------------------------------------------ 1. FPE bijectivity and Unicode forms
@pytest.mark.parametrize(("kind", "maker"), [("IBAN", make_ibans), ("TCKN", make_tckns), ("PHONE", make_phones)])
def test_fpe_is_bijective_valid_and_reversible_over_1000_unique_values(kind, maker):
    values = maker(random.Random(3400), 1000)
    assert len(set(values)) == 1000
    session = FpeSession(key=KEY)
    fakes = [session.protect(kind, value) for value in values]
    assert all(fake is not None for fake in fakes)
    assert len(set(fakes)) == 1000, "two real values collapsed onto one fake value"
    for value, fake in zip(values, fakes, strict=True):
        assert fake != value and not shares_run(re.sub(r"\D", "", fake), re.sub(r"\D", "", value))
        assert session.real_value(fake) == value
        assert [ch.isdigit() for ch in fake] == [ch.isdigit() for ch in value], "layout must be preserved"
        if kind == "IBAN":
            assert fake.upper().replace(" ", "").startswith("TR") and iban_valid(fake) and len(fake) == len(value)
        if kind == "TCKN":
            assert tckn_valid(fake)
        if kind == "PHONE":
            assert fake[:5] == value[:5], "country code and the mobile 5 stay, so the fake still looks like a mobile number"
    assert session.restore_text(" ; ".join(fakes)) == " ; ".join(values)
    twin = FpeSession(key=KEY)
    assert [twin.protect(kind, value) for value in values[:100]] == fakes[:100], "same key, same value, same fake"
    session.close()
    assert len(session) == 0 and session.key == b""


FULLWIDTH_TCKN = "".join(chr(0xFF10 + int(ch)) for ch in SECRETS["tckn"])
ARABIC_TCKN = "".join(chr(0x0660 + int(ch)) for ch in SECRETS["tckn"])


@pytest.mark.parametrize("glyphs", [FULLWIDTH_TCKN, ARABIC_TCKN])
def test_non_ascii_digit_identifiers_are_still_caught_and_never_crash_the_screen(glyphs):
    for mode in ("token", "fpe"):
        vault = SessionVault(mode)
        result = tokenize_text(f"kimlik {glyphs} lütfen", vault)
        assert result.counts == {"TCKN": 1}, mode
        assert glyphs not in result.text and SECRETS["tckn"] not in result.text
        assert detokenize_text(result.text, vault) == f"kimlik {SECRETS['tckn']} lütfen"


def test_fullwidth_identifier_does_not_slip_through_the_proxy_when_not_fail_closed(make_proxy, upstream):
    proxy = make_proxy(token_mode="fpe", fail_closed=False)
    body = {"model": "m", "messages": [{"role": "user", "content": f"kimlik {FULLWIDTH_TCKN} ve {ARABIC_TCKN}"}]}
    status, _headers, _data = proxy.request("POST", "/v1/chat/completions", body)
    assert status == 200
    wire = upstream.requests[-1]["body"].decode("utf-8")
    assert FULLWIDTH_TCKN not in wire and ARABIC_TCKN not in wire and SECRETS["tckn"] not in wire


def test_iban_with_no_break_and_thin_spaces_is_detected_and_keeps_its_layout():
    odd = "TR33\u00a00006 1005\u202f1978 6457 8413 26"
    text = f"hesap {odd} tamam"
    assert [item.kind for item in detect(text)] == ["IBAN"]
    vault = SessionVault("fpe")
    result = tokenize_text(text, vault)
    assert result.text.startswith("hesap TR") and result.text.endswith(" tamam")
    assert "0006" not in result.text and "1978" not in result.text
    assert detokenize_text(result.text, vault) == "hesap TR33 0006 1005 1978 6457 8413 26 tamam"


def test_api_token_is_compared_in_constant_time_and_odd_headers_never_500(make_proxy):
    proxy = make_proxy(token="correct-horse-battery")
    path = "/api/audit-status"
    with mock.patch.object(llm_proxy.hmac, "compare_digest", wraps=llm_proxy.hmac.compare_digest) as spy:
        assert proxy.request("GET", path, headers={llm_proxy.TOKEN_HEADER: "wrong"})[0] == 401
        assert proxy.request("GET", path)[0] == 401
        assert proxy.request("GET", path, headers={llm_proxy.TOKEN_HEADER: "pässword-é"})[0] == 401
    assert spy.call_count >= 3
    assert proxy.request("GET", path, headers={llm_proxy.TOKEN_HEADER: "correct-horse-battery"})[0] == 200


# ------------------------------------------------------------------------------------------------ 2. streaming detokenizer
def _vault_with_tokens(mode: str) -> tuple[SessionVault, str, str]:
    vault = SessionVault(mode)
    source = (f"IBAN {SECRETS['iban']} TCKN {SECRETS['tckn']} posta {SECRETS['email']} tel {SECRETS['phone']} "
              f"kart {SECRETS['card']}.")
    masked = tokenize_text(source, vault).text
    answer = ("Tamam. " + masked + " Tekrar: " + masked.split(" ")[1] + " ve " + masked.split(" ")[3] + ". Sonra 5 madde, 12 adet, 0555 ve 4111.") * 3
    return vault, answer, detokenize_text(answer, vault)


def _chunks(text: str, rng: random.Random, sizes: tuple[int, ...] | None) -> list[str]:
    out, cursor = [], 0
    while cursor < len(text):
        size = rng.choice(sizes) if sizes else rng.randint(1, 40)
        out.append(text[cursor:cursor + size])
        cursor += size
    return out


@pytest.mark.parametrize("mode", ["token", "fpe"])
def test_split_tokens_restore_losslessly_for_every_chunking(mode):
    vault, answer, expected = _vault_with_tokens(mode)
    assert SECRETS["iban"] in expected and SECRETS["email"] in expected and answer != expected
    max_token = max(len(token) for token in vault.tokens)
    rng = random.Random(341)
    plans = [(1,), (2,), (3,), (7,), None, None, None]
    for plan in plans:
        for _attempt in range(40 if plan is None else 1):
            detok = StreamDetokenizer(vault)
            emitted = ""
            for piece in _chunks(answer, rng, plan):
                emitted += detok.feed(piece)
                assert expected.startswith(emitted), "a half restored token leaked"
                assert detok.held_len < max_token, "the hold-back window grew past one token"
            emitted += detok.flush()
            assert emitted == expected and not detok.pending


def test_stream_detokenizer_memory_is_bounded_by_the_longest_token_not_the_stream():
    vault, answer, expected = _vault_with_tokens("fpe")
    detok = StreamDetokenizer(vault)
    peak, out = 0, ""
    for piece in _chunks(answer * 200, random.Random(5), (4,)):
        out += detok.feed(piece)
        peak = max(peak, detok.held_len)
    out += detok.flush()
    assert out == expected * 200 and peak < max(len(token) for token in vault.tokens)


class _Stub:
    def __init__(self, mapping: dict[str, str]) -> None:
        self._mapping = mapping
        self.tokens = frozenset(mapping)

    def real_value(self, token: str) -> str | None:
        return self._mapping.get(token)


def test_a_token_that_is_a_prefix_of_a_longer_token_waits_for_the_longer_one():
    vault = _Stub({"AB12": "short", "AB1234": "long"})
    for plan in ((1,), (2,), (3,)):
        detok = StreamDetokenizer(vault)
        out = "".join(detok.feed(piece) for piece in _chunks("x AB1234 y AB12 z AB1", random.Random(1), plan)) + detok.flush()
        assert out == "x long y short z AB1"


def test_unfinished_token_at_the_end_of_the_stream_is_flushed_verbatim():
    vault = _Stub({"«VG:IBAN:01»": "REAL"})
    detok = StreamDetokenizer(vault)
    assert detok.feed("a «VG:IB") == "a " and detok.pending
    assert detok.flush() == "«VG:IB" and not detok.pending


def _sse(obj, event: str | None = None) -> bytes:
    data = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
    return ((f"event: {event}\n" if event else "") + f"data: {data}\n\n").encode("utf-8")


def _drain(detok: SSEDetokenizer, frames: list[bytes], cut: int) -> str:
    raw = b"".join(frames)
    out = b""
    for i in range(0, len(raw), cut):
        out += b"".join(detok.feed(raw[i:i + cut]))
    out += b"".join(detok.finish())
    return out.decode("utf-8")


@pytest.mark.parametrize("shape", ["bare_delta", "gemini", "legacy_text", "thinking"])
def test_less_common_stream_shapes_are_restored_too(shape):
    vault = SessionVault("fpe")
    token = tokenize_text(SECRETS["iban"], vault).text
    halves = [token[:11], token[11:19], token[19:]]
    frames = {
        "bare_delta": [_sse({"delta": part}) for part in halves],
        "gemini": [_sse({"candidates": [{"content": {"parts": [{"text": part}]}}]}) for part in halves],
        "legacy_text": [_sse({"choices": [{"index": 0, "text": part}]}) for part in halves],
        "thinking": [_sse({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": part}}) for part in halves],
    }[shape]
    for cut in (1, 5, 4096):
        text = _drain(SSEDetokenizer(vault), frames, cut)
        assert SECRETS["iban"] in text and token not in text, (shape, cut)


def test_lone_carriage_return_event_separators_do_not_swallow_the_stream():
    vault = SessionVault("token")
    token = tokenize_text(SECRETS["iban"], vault).text
    raw = ('data: {"choices":[{"index":0,"delta":{"content":' + json.dumps(token) + "}}]}\r\r").encode("utf-8")
    detok = SSEDetokenizer(vault)
    out = b"".join(detok.feed(raw)) + b"".join(detok.finish())
    assert SECRETS["iban"].encode() in out and token.encode() not in out


@pytest.mark.parametrize("mode", ["token", "fpe"])
@pytest.mark.parametrize("path", ["/v1/chat/completions", "/v1/messages"])
def test_streaming_through_the_proxy_gives_back_every_real_value(make_proxy, upstream, mode, path):
    proxy = make_proxy(token_mode=mode)
    status, _headers, data = proxy.request("POST", path, {**BODY, "stream": True})
    assert status == 200
    deltas = []
    for line in data.decode("utf-8").splitlines():
        if line.startswith("data: ") and line != "data: [DONE]":
            event = json.loads(line[6:])
            deltas.append((event.get("choices") or [{}])[0].get("delta", {}).get("content") or event.get("delta", {}).get("text") or "")
    text = "".join(deltas)
    for raw in (SECRETS["iban"], SECRETS["tckn"], SECRETS["email"], SECRETS["phone"], SECRETS["card"]):
        assert raw in text, raw
    assert all(raw.encode() not in upstream.requests[-1]["body"] for raw in (SECRETS["iban"], SECRETS["tckn"], SECRETS["email"]))


# ------------------------------------------------------------------------------------------------ 3. audit telemetry honesty
def _storage(directory) -> bytes:
    return b"".join(path.read_bytes() for path in sorted(directory.glob("audit_ledger.db*")))


def _meta(path) -> dict[str, int]:
    conn = sqlite3.connect(str(path))
    try:
        return dict(conn.execute("SELECT key, value FROM audit_meta").fetchall())
    finally:
        conn.close()


def _slow_writer(gate: threading.Event):
    original = AuditSink._write

    def slow(self, item):
        gate.wait(10)
        return original(self, item)

    return mock.patch.object(AuditSink, "_write", slow)


def test_forced_queue_overflow_is_counted_persisted_and_shown_honestly(tmp_path):
    gate = threading.Event()
    with _slow_writer(gate):
        sink = AuditSink(tmp_path / "audit_ledger.db", queue_limit=3)
        for _ in range(20):
            sink.observe(BODY, "TestApp/1.0", "api.example.test")
        gate.set()
        sink.flush()
        status = sink.status()
        sink.close()
    meta = _meta(tmp_path / "audit_ledger.db")
    assert meta["received_events"] == 20
    assert meta["dropped_events"] >= 15 and meta["written_events"] + meta["dropped_events"] == 20
    assert status["dropped_events"] == meta["dropped_events"]
    pct = status["telemetry_completeness_pct"]
    assert isinstance(pct, int) and pct == 100 * meta["written_events"] // 20 and pct < 100
    summary = window_summary(tmp_path / "audit_ledger.db")
    assert summary["telemetry"] == {"received": 20, "written": meta["written_events"], "dropped": meta["dropped_events"], "completeness_pct": pct}
    page, _seal = shadow_report.render(summary)
    assert "Telemetri bütünlüğü" in page and f"%{pct}" in page
    assert f"{meta['dropped_events']} olay düştü" in page and 'class="warn"' in page
    blob = _storage(tmp_path)
    for piece in RAW_PIECES:
        assert piece.encode("utf-8") not in blob and piece not in page


def test_a_clean_run_reports_one_hundred_percent_without_a_warning(tmp_path):
    sink = AuditSink(tmp_path / "audit_ledger.db")
    for _ in range(5):
        sink.observe(BODY, "TestApp/1.0", "api.example.test")
    sink.flush()
    sink.close()
    assert _meta(tmp_path / "audit_ledger.db") == {"received_events": 5, "written_events": 5, "dropped_events": 0}
    page, _seal = shadow_report.render(window_summary(tmp_path / "audit_ledger.db"))
    assert "Telemetri bütünlüğü" in page and "%100" in page and 'class="warn"' not in page


def test_counters_survive_a_restart_and_a_database_from_v33_is_upgraded(tmp_path):
    path = tmp_path / "audit_ledger.db"
    first = AuditSink(path)
    first.observe(BODY, "A", "h")
    first.flush()
    first.close()
    second = AuditSink(path)
    second.observe(BODY, "A", "h")
    second.flush()
    second.close()
    assert _meta(path)["received_events"] == 2 and _meta(path)["written_events"] == 2
    old = tmp_path / "old" / "audit_ledger.db"
    old.parent.mkdir()
    conn = sqlite3.connect(str(old))
    conn.executescript(audit_mode._SCHEMA.split(";")[0] + ";")
    conn.close()
    assert window_summary(old)["telemetry"]["completeness_pct"] == 100
    upgraded = AuditSink(old)
    upgraded.close()
    assert _meta(old) == {"received_events": 0, "written_events": 0, "dropped_events": 0}


def test_concurrent_observers_never_lose_count_of_an_event(tmp_path):
    gate = threading.Event()
    with _slow_writer(gate):
        sink = AuditSink(tmp_path / "audit_ledger.db", queue_limit=7)
        workers = [threading.Thread(target=lambda: [sink.observe(BODY, "A", "h") for _ in range(250)]) for _ in range(8)]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
        gate.set()
        sink.flush()
        sink.close()
    meta = _meta(tmp_path / "audit_ledger.db")
    assert meta["received_events"] == 2000 and meta["written_events"] + meta["dropped_events"] == 2000


def test_audit_status_endpoint_and_cockpit_card_carry_the_integrity_numbers(make_proxy, tmp_path):
    sink = AuditSink(tmp_path / "audit_ledger.db")
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=sink)
    proxy.request("POST", "/v1/chat/completions", BODY)
    sink.flush()
    status, _headers, data = proxy.request("GET", "/api/audit-status")
    sink.close()
    audit = json.loads(data)["audit"]
    assert status == 200 and audit["telemetry_completeness_pct"] == 100 and audit["dropped_events"] == 0
    script = (llm_proxy.__file__.replace("proxy\\llm_proxy.py", "web\\app.js").replace("proxy/llm_proxy.py", "web/app.js"))
    source = open(script, encoding="utf-8").read()
    assert "telemetry_completeness_pct" in source and "audit-telemetry" in source


# ------------------------------------------------------------------------------------------------ 4. zero traceback / zero PII on failure
@pytest.mark.parametrize("target", ["screen_body", "detokenize_json"])
def test_internal_failures_return_a_plain_500_and_leak_neither_values_nor_traceback(make_proxy, capfd, target):
    proxy = make_proxy(fail_closed=False)

    def boom(*_args, **_kwargs):
        raise RuntimeError(f"exploded while handling {SECRETS['iban']} / {SECRETS['email']}")

    with mock.patch.object(llm_proxy, target, boom):
        status, _headers, data = proxy.request("POST", "/v1/chat/completions", BODY)
    assert status == 500
    assert json.loads(data)["error"]["type"] == "internal_error"
    shown = data.decode("utf-8") + capfd.readouterr().err
    for piece in (*RAW_PIECES, "Traceback", "RuntimeError", "File \"", ".py"):
        assert piece not in shown, piece


def test_a_failing_get_route_is_also_a_plain_500(make_proxy, capfd, tmp_path):
    sink = AuditSink(tmp_path / "audit_ledger.db")
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=sink)
    with mock.patch.object(AuditSink, "status", side_effect=RuntimeError(SECRETS["iban"])):
        status, _headers, data = proxy.request("GET", "/api/audit-status")
    sink.close()
    shown = data.decode("utf-8") + capfd.readouterr().err
    assert status == 500 and SECRETS["iban"] not in shown and "Traceback" not in shown
