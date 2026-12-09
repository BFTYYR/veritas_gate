"""Format-preserving tokenization: shape, checksums, determinism per session key, lossless in-memory round trip, zero raw value on the way out."""
from __future__ import annotations

import random
import re
import statistics
import time

from veritas_gate.engine import fpe_bridge
from veritas_gate.engine.detectors import detect, iban_valid, tckn_valid
from veritas_gate.engine.fpe_bridge import FpeSession
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, tokenize_text

RNG = random.Random(20261210)


def make_iban() -> str:
    body = "".join(RNG.choice("0123456789") for _ in range(22))
    return "TR" + fpe_bridge._iban_check(body, "TR") + body


def make_tckn() -> str:
    d = [RNG.randint(1, 9)] + [RNG.randint(0, 9) for _ in range(8)]
    tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    return "".join(map(str, d)) + str(tenth) + str((sum(d) + tenth) % 10)


def make_email() -> str:
    word = "".join(RNG.choice("abcdefghijklmnopqrstuvwxyz") for _ in range(8))
    return f"{word}.{RNG.randint(10, 99)}@sirket-{word[:3]}.com"


def digits_only(text: str) -> str:
    return re.sub(r"\D", "", text)


def test_generators_make_values_the_detectors_accept():
    assert all(iban_valid(make_iban()) and tckn_valid(make_tckn()) for _ in range(20))


def test_one_hundred_random_values_of_each_kind_round_trip_exactly_and_keep_their_shape():
    session = FpeSession()
    for make, kind in ((make_iban, "IBAN"), (make_tckn, "TCKN"), (make_email, "EMAIL")):
        for _ in range(100):
            real = make()
            fake = session.protect(kind, real)
            assert fake is not None and fake != real
            assert session.real_value(fake) == real
            assert session.restore_text(f"alan: {fake}.") == f"alan: {real}."
            if kind == "IBAN":
                assert iban_valid(fake) and fake.startswith("TR") and len(fake) == 26
            elif kind == "TCKN":
                assert tckn_valid(fake) and len(fake) == 11
            else:
                assert re.fullmatch(r"anon_[0-9a-f]{12}@redacted\.local", fake)


def test_a_fake_value_never_contains_or_overlaps_the_original():
    session = FpeSession()
    for _ in range(100):
        for kind, real in (("IBAN", make_iban()), ("TCKN", make_tckn())):
            fake = session.protect(kind, real)
            assert real not in fake and fake not in real
            assert not fpe_bridge.shares_run(digits_only(real), digits_only(fake)), (kind, real, fake)


def test_same_value_same_fake_inside_a_session_and_different_fakes_under_another_key():
    first, second = FpeSession(), FpeSession()
    values = [make_iban() for _ in range(25)] + [make_tckn() for _ in range(25)]
    kinds = ["IBAN"] * 25 + ["TCKN"] * 25
    fakes_first = [first.protect(k, v) for k, v in zip(kinds, values, strict=True)]
    assert fakes_first == [first.protect(k, v) for k, v in zip(kinds, values, strict=True)]
    fakes_second = [second.protect(k, v) for k, v in zip(kinds, values, strict=True)]
    assert sum(a == b for a, b in zip(fakes_first, fakes_second, strict=True)) == 0
    pinned = bytes(range(32))
    assert FpeSession(key=pinned).protect("TCKN", values[30]) == FpeSession(key=pinned).protect("TCKN", values[30])


def test_the_key_alone_inverts_the_permutation_without_any_stored_map():
    key = FpeSession().key
    for _ in range(40):
        iban, tckn = make_iban(), make_tckn()
        assert fpe_bridge.restore_digits(key, "IBAN", fpe_bridge.format_preserving(key, "IBAN", iban)) == iban
        assert fpe_bridge.restore_digits(key, "TCKN", fpe_bridge.format_preserving(key, "TCKN", tckn)) == tckn
    phone = "+90 532 123 45 67"
    fake_phone = fpe_bridge.format_preserving(key, "PHONE", phone)
    assert fake_phone != phone and fake_phone.startswith("+90 5") and re.fullmatch(r"\+90 \d{3} \d{3} \d{2} \d{2}", fake_phone)
    assert fpe_bridge.restore_digits(key, "PHONE", fake_phone) == phone


def test_spaced_iban_keeps_its_grouping_and_amounts_and_references_keep_their_punctuation_and_case():
    session = FpeSession()
    spaced = "TR33 0006 1005 1978 6457 8413 26"
    fake = session.protect("IBAN", spaced)
    assert [len(part) for part in fake.split()] == [len(part) for part in spaced.split()] and iban_valid(fake)
    amount = session.protect("AMOUNT", "12.500,75 TL")
    assert re.fullmatch(r"[1-9]\d\.\d{3},\d{2} TL", amount) and amount != "12.500,75 TL"
    reference = session.protect("REF", "SOZ-2026/Ab-4471")
    assert re.fullmatch(r"[A-Z]{3}-\d{4}/[A-Z][a-z]-\d{4}", reference) and reference != "SOZ-2026/Ab-4471"
    assert session.real_value(reference) == "SOZ-2026/Ab-4471" and session.real_value(amount) == "12.500,75 TL"


def test_kinds_and_values_the_bridge_does_not_shape_return_none_and_nothing_is_remembered():
    session = FpeSession()
    assert session.protect("CARD", "4111 1111 1111 1111") is None
    assert session.protect("IBAN", "DE89370400440532013000") is None
    assert session.protect("TCKN", "12345678901") is None
    assert len(session) == 0


def test_closing_the_session_forgets_every_mapping():
    session = FpeSession()
    real = make_tckn()
    fake = session.protect("TCKN", real)
    session.close()
    assert len(session) == 0 and session.real_value(fake) is None and session.key == b""
    assert session.restore_text(fake) == fake


def test_the_proxy_tokenizer_in_fpe_mode_uses_the_bridge_and_restores_losslessly():
    iban, tckn, mail = make_iban(), make_tckn(), "ayse.yilmaz@sirket-ornek.com"
    text = f"IBAN {iban}, TCKN {tckn}, posta {mail}, tutar 12.500 TL."
    vault = SessionVault("fpe")
    result = tokenize_text(text, vault)
    for real in (iban, tckn, mail):
        assert real not in result.text
    assert "anon_" in result.text and "@redacted.local" in result.text and "12.500 TL" in result.text
    shapes = {d.kind: d.value for d in detect(result.text)}
    assert iban_valid(shapes["IBAN"]) and tckn_valid(shapes["TCKN"])
    assert tokenize_text(text, vault).text == result.text
    assert detokenize_text(result.text, vault) == text
    assert tokenize_text(text, SessionVault("fpe")).text != result.text


def test_five_hundred_calls_stay_far_below_the_latency_budget():
    session = FpeSession()
    samples = []
    for index in range(500):
        real = (make_iban, make_tckn, make_email)[index % 3]()
        kind = ("IBAN", "TCKN", "EMAIL")[index % 3]
        started = time.perf_counter()
        assert session.protect(kind, real) is not None
        samples.append((time.perf_counter() - started) * 1000)
    assert statistics.median(samples) < 2.0, statistics.median(samples)
