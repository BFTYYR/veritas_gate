"""Detector checksums, reversible tokenization and chunk-boundary-safe streaming restore."""
from __future__ import annotations

import base64
import json

import pytest

from veritas_gate.engine.detectors import detect, iban_valid, luhn_valid, tckn_valid
from veritas_gate.engine.tokenizer import (
    SessionVault,
    StreamDetokenizer,
    detokenize_json,
    detokenize_text,
    scan_text,
    tokenize_json,
    tokenize_text,
)

VALID_IBAN = "TR330006100519786457841326"
VALID_TCKN = "10000000146"
VALID_CARD = "4111 1111 1111 1111"


def _kinds(text: str) -> list[str]:
    return [d.kind for d in detect(text)]


def _jwt() -> str:
    def b64(obj) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()

    return f"{b64({'alg': 'HS256', 'typ': 'JWT'})}.{b64({'sub': '1234567890', 'name': 'Ayse'})}.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"


# ------------------------------------------------------------------ checksums
def test_iban_mod97_accepts_valid_and_rejects_a_changed_digit():
    assert iban_valid(VALID_IBAN) and iban_valid("TR33 0006 1005 1978 6457 8413 26")
    assert not iban_valid("TR330006100519786457841327")
    assert not iban_valid("TR3300061005197864578413")  # wrong Turkish length
    assert _kinds(f"IBAN {VALID_IBAN} ok") == ["IBAN"]
    assert _kinds("IBAN TR330006100519786457841327 ok") == []


def test_tckn_mod11_accepts_valid_and_rejects_invalid():
    assert tckn_valid(VALID_TCKN)
    for bad in ("10000000147", "10000000156", "12345678901", "00000000000", "1000000014"):
        assert not tckn_valid(bad)
    assert _kinds(f"TCKN {VALID_TCKN}, devam") == ["TCKN"]
    assert _kinds("TCKN 12345678901 devam") == []


def test_luhn_cards_with_and_without_separators():
    assert luhn_valid("4111111111111111") and not luhn_valid("4111111111111112")
    assert _kinds(f"kart {VALID_CARD} bitti") == ["CARD"]
    assert _kinds("kart 4111-1111-1111-1111 bitti") == ["CARD"]
    assert _kinds("kart 4111111111111111 bitti") == ["CARD"]
    assert _kinds("kart 4111 1111 1111 1112 bitti") == []
    assert _kinds(f"{VALID_CARD} 2026") == ["CARD"]  # the longest valid run wins even next to extra digits


@pytest.mark.parametrize("phone", [
    "+905321234567", "+90 532 123 45 67", "+90 (532) 123-45-67", "0532 123 45 67", "05321234567", "+44 20 7946 0958", "+1 415-555-0132",
])
def test_seven_phone_formats(phone):
    found = detect(f"Ara: {phone} lütfen")
    assert [d.kind for d in found] == ["PHONE"] and found[0].value == phone


@pytest.mark.parametrize("text,kind", [
    ("sk-" "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f", "APIKEY"),
    ("sk-" "ant-api03-Zx9Yw8Vv7Uu6Tt5Ss4Rr3Qq2Pp1Oo0Nn", "APIKEY"),
    ("ghp_" "abcdefghijklmnopqrstuvwxyz0123456789", "APIKEY"),
    ("AIzaSyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q", "APIKEY"),
    ("AKIA" "ABCDEFGHIJKLMNOP", "APIKEY"),
    ("xoxb-1234567890-abcdefghij", "APIKEY"),
])
def test_api_keys(text, kind):
    found = detect(f"anahtar {text} burada")
    assert [d.kind for d in found] == [kind] and found[0].value == text


def test_bearer_masks_the_token_but_keeps_the_word():
    found = detect("Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456")
    assert [d.kind for d in found] == ["APIKEY"] and found[0].value == "abcdefghijklmnopqrstuvwxyz123456"
    assert detect("the Bearer token is short") == []


def test_pem_private_key_and_truncated_header_and_jwt():
    pem = "-----BEGIN RSA " "PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----"
    assert _kinds(f"anahtar:\n{pem}\nbitti") == ["PEM"]
    assert _kinds("-----BEGIN " "PRIVATE KEY----- kesik") == ["PEM"]
    assert _kinds(f"token {_jwt()} son") == ["JWT"]
    assert _kinds("eyJabcdefgh.eyJabcdefgh.abcdefgh") == []  # right shape, header is not JSON with alg


def test_email_detection():
    assert _kinds("yaz: ayse.yilmaz@sirket-ornek.com, sonra") == ["EMAIL"]
    assert _kinds("john.doe+tag@acme-example.org.") == ["EMAIL"]


# ------------------------------------------------------------------ false-positive shield
@pytest.mark.parametrize("text", [
    "Toplantı 07.12.2026 saat 14:30", "ISO 2026-12-07T14:30:00Z", "sürüm 1.1.2 ve v10.20.30", "tutar 12.500 TL", "toplam 1.234,56 EUR",
    "sipariş 12345678", "IP 192.168.1.10 portu 8080", "oda 05 kat 3", "yüzde 99.5", "pi 3.14159265358979", "1.100.000.000 TL",
    "Bearer", "sk-kısa", "TR33 kısa metin", "1234 5678",
])
def test_dates_versions_amounts_and_plain_numbers_are_never_touched(text):
    vault = SessionVault()
    result = tokenize_text(text, vault)
    assert result.text == text and result.counts == {} and len(vault) == 0


# ------------------------------------------------------------------ tokenization
FULL = (
    f"IBAN {VALID_IBAN}, TCKN {VALID_TCKN}, kart {VALID_CARD}, tel +90 532 123 45 67 ve 0532 123 45 67, "
    "mail ayse.yilmaz@sirket-ornek.com, key sk-" "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f, "
    "ghp_" "abcdefghijklmnopqrstuvwxyz0123456789, tarih 07.12.2026, tutar 12.500 TL, sürüm 1.1.2"
)
SENSITIVE = [VALID_IBAN, VALID_TCKN, VALID_CARD, "532 123 45 67", "ayse.yilmaz", "Ab3dE5gH7j", "ghp_" "abcdef"]


def test_token_mode_removes_every_sensitive_value_and_round_trips():
    vault = SessionVault("token")
    result = tokenize_text(FULL, vault)
    for value in SENSITIVE:
        assert value not in result.text
    assert "«VG:IBAN:01»" in result.text and "«VG:PHONE:02»" in result.text and "«VG:APIKEY:02»" in result.text
    assert "07.12.2026" in result.text and "12.500 TL" in result.text and "1.1.2" in result.text
    assert result.counts == {"IBAN": 1, "TCKN": 1, "CARD": 1, "PHONE": 2, "EMAIL": 1, "APIKEY": 2}
    assert detokenize_text(result.text, vault) == FULL


def test_same_value_gets_the_same_token_within_a_session_but_not_across_sessions():
    a, b = SessionVault(), SessionVault()
    text = f"{VALID_IBAN} ve yine {VALID_IBAN}"
    first = tokenize_text(text, a).text
    assert first.count("«VG:IBAN:01»") == 2 and "IBAN:02" not in first
    assert a.session_id != b.session_id and a._key != b._key  # per-session CSPRNG secrets


def test_format_preserving_mode_keeps_shape_and_checksums_and_round_trips():
    vault = SessionVault("fpe")
    result = tokenize_text(FULL, vault)
    for value in SENSITIVE:
        assert value not in result.text
    synthetic = {d.kind: d.value for d in detect(result.text)}
    assert iban_valid(synthetic["IBAN"]) and synthetic["IBAN"].startswith("TR") and len(synthetic["IBAN"]) == 26
    assert tckn_valid(synthetic["TCKN"])
    assert luhn_valid(synthetic["CARD"].replace(" ", "")) and synthetic["CARD"].count(" ") == 3
    assert detokenize_text(result.text, vault) == FULL


def test_json_walk_tokenizes_values_not_keys_and_restores():
    vault = SessionVault()
    body = {"model": "gpt-x", "messages": [{"role": "user", "content": f"IBAN {VALID_IBAN}"}, {"role": "user", "content": [{"type": "text", "text": "mail ayse.yilmaz@sirket-ornek.com"}]}], "n": 1}
    clean, counts = tokenize_json(body, vault)
    assert VALID_IBAN not in json.dumps(clean) and "ayse.yilmaz" not in json.dumps(clean)
    assert counts == {"IBAN": 1, "EMAIL": 1} and clean["n"] == 1 and set(clean) == set(body)
    assert detokenize_json(clean, vault) == body


def test_audit_scan_changes_nothing():
    result = scan_text(FULL)
    assert result.text == FULL and result.counts["IBAN"] == 1 and result.high_risk


# ------------------------------------------------------------------ streaming
def _stream(text: str, vault: SessionVault, cuts: list[int]) -> tuple[str, list[str]]:
    detok, emitted, last = StreamDetokenizer(vault), [], 0
    for cut in [*cuts, len(text)]:
        emitted.append(detok.feed(text[last:cut]))
        last = cut
    emitted.append(detok.flush())
    return "".join(emitted), emitted


def test_token_split_at_every_possible_boundary_is_restored_without_a_half_token():
    vault = SessionVault()
    masked = tokenize_text(f"a {VALID_IBAN} b ayse.yilmaz@sirket-ornek.com c", vault).text
    for cut in range(len(masked) + 1):
        restored, parts = _stream(masked, vault, [cut])
        assert restored == detokenize_text(masked, vault)
        assert all("«" not in part and "VG:" not in part for part in parts), (cut, parts)


def test_documented_split_between_vg_ib_and_an_01():
    vault = SessionVault()
    token = vault.token_for("IBAN", VALID_IBAN)
    assert token == "«VG:IBAN:01»"
    detok = StreamDetokenizer(vault)
    first, second = detok.feed("Hesap «VG:IB"), detok.feed("AN:01» tamam")
    assert first == "Hesap " and detok.pending is False and second == f"{VALID_IBAN} tamam"


def test_one_character_at_a_time_in_both_modes():
    for mode in ("token", "fpe"):
        vault = SessionVault(mode)
        masked = tokenize_text(FULL, vault).text
        restored, _ = _stream(masked, vault, list(range(1, len(masked))))
        assert restored == FULL


def test_unknown_token_look_alikes_and_trailing_fragment_survive_flush():
    vault = SessionVault()
    vault.token_for("IBAN", VALID_IBAN)
    restored, _ = _stream("x «VG:IBAN:09» y «VG:IB", vault, [5, 9])
    assert restored == "x «VG:IBAN:09» y «VG:IB"
