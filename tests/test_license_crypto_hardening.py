"""Phase 2: multi-kid key rotation, clock-skew, and cryptographic edge-case hardening for VG1. licenses."""
from __future__ import annotations

import base64
import hashlib
import secrets
import time
from pathlib import Path

import pytest

from veritas_gate.licensing import offline_license as lic

NOW = 1_800_000_000


def _make_key() -> tuple[int, tuple[int, int], str]:
    d = secrets.randbelow(lic.N - 1) + 1
    pub = lic.public_from_private(d)
    return d, pub, lic.key_id(pub)


def _payload(kid: str, **over) -> dict:
    data = {"v": 1, "product": lic.PRODUCT, "tier": "team", "kid": kid, "org": "Acme", "seats": 10, "iat": NOW - 10, "exp": NOW + 3600}
    data.update(over)
    return data


def _sign_raw_bytes(d: int, raw_payload: bytes) -> str:
    body = f"{lic.PREFIX}.{lic.b64e(raw_payload)}"
    r, s = lic.ecdsa_sign(d, hashlib.sha256(body.encode("ascii")).digest())
    return f"{body}.{lic.b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def _encode_der_sig(r: int, s: int) -> bytes:
    def _der_int(val: int) -> bytes:
        b = val.to_bytes((val.bit_length() + 8) // 8, "big")
        return bytes([0x02, len(b)]) + b

    inner = _der_int(r) + _der_int(s)
    return bytes([0x30, len(inner)]) + inner


def test_multi_kid_rotation_dict_and_multi_block_pem(tmp_path: Path) -> None:
    d_old, pub_old, kid_old = _make_key()
    d_new, pub_new, kid_new = _make_key()
    d_unknown, _pub_unknown, kid_unknown = _make_key()

    tok_old = lic.sign_payload(d_old, _payload(kid_old))
    tok_new = lic.sign_payload(d_new, _payload(kid_new))
    tok_unknown = lic.sign_payload(d_unknown, _payload(kid_unknown))

    # Both keys active simultaneously via dict.
    rotated = {kid_old: pub_old, kid_new: pub_new}
    assert lic.verify_token(tok_old, rotated, NOW)["code"] == "VALID"
    assert lic.verify_token(tok_new, rotated, NOW)["code"] == "VALID"
    assert lic.verify_token(tok_unknown, rotated, NOW)["code"] == "BAD_SIGNATURE"

    # Both keys active simultaneously via concatenated multi-block PEM file.
    pem_file = tmp_path / "rotated_pubs.pem"
    pem_file.write_text(lic.public_key_pem(pub_old) + "\n" + lic.public_key_pem(pub_new), encoding="utf-8")
    loaded = lic.load_public_keys(explicit=str(pem_file))
    assert kid_old in loaded and kid_new in loaded
    assert lic.verify_token(tok_old, loaded, NOW)["code"] == "VALID"
    assert lic.verify_token(tok_new, loaded, NOW)["code"] == "VALID"

    # Removing old key invalidates old token while new token stays valid.
    after_drop = {kid_new: pub_new}
    assert lic.verify_token(tok_old, after_drop, NOW)["code"] == "BAD_SIGNATURE"
    assert lic.verify_token(tok_new, after_drop, NOW)["code"] == "VALID"


def test_clock_skew_expiry_and_payload_type_matrix() -> None:
    d, pub, kid = _make_key()
    keys = {kid: pub}

    # Exact 1-second expiry boundary.
    exp_tok = lic.sign_payload(d, _payload(kid, iat=NOW - 10, exp=NOW + 5))
    assert lic.verify_token(exp_tok, keys, NOW + 5)["code"] == "VALID"
    assert lic.verify_token(exp_tok, keys, NOW + 6)["code"] == "EXPIRED"

    # Clock skew: +60s accepted, +3600s rejected as FUTURE_IAT.
    within_skew = lic.sign_payload(d, _payload(kid, iat=NOW + 60, exp=NOW + 3600))
    assert lic.verify_token(within_skew, keys, NOW)["code"] == "VALID"
    far_future = lic.sign_payload(d, _payload(kid, iat=NOW + 3600, exp=NOW + 7200))
    assert lic.verify_token(far_future, keys, NOW)["code"] == "FUTURE_IAT"

    # Invalid payload shapes, null bytes, and unexpected JSON types.
    bad_payloads = [
        _payload(kid, exp=NOW - 10),  # exp == iat
        _payload(kid, exp=NOW - 11),  # exp < iat
        _payload(kid, tier=["enterprise"]),
        _payload(kid, exp="never"),
        _payload(kid, seats=-1),
        _payload(kid, seats=10**9),
        _payload(kid, iat=True),
        _payload(kid, org=123),
        _payload(kid, org="Acme\x00Evil"),
        _payload(kid, org="Acme\nInjected"),
    ]
    for bad in bad_payloads:
        tok = lic.sign_payload(d, bad)
        res = lic.verify_token(tok, keys, NOW)
        assert not res["valid"] and res["code"] == "BAD_PAYLOAD", bad


def test_malformed_encodings_der_sig_wrong_curve_and_dos() -> None:
    d, pub, kid = _make_key()
    keys = {kid: pub}

    # Invalid base64url (including len % 4 == 1) and invalid UTF-8 payload bytes.
    assert lic.verify_token("VG1.a.b", keys, NOW)["code"] == "BAD_BASE64"
    assert lic.verify_token(_sign_raw_bytes(d, b"\xff\xfe\x80"), keys, NOW)["code"] == "BAD_PAYLOAD"

    # Empty, truncated, oversized, and DER-encoded signatures rejected cleanly.
    tok = lic.sign_payload(d, _payload(kid))
    head, _dot, sig_b64 = tok.rpartition(".")
    assert lic.verify_token(f"{head}.", keys, NOW)["code"] == "BAD_BASE64"
    raw_sig = lic.b64d(sig_b64)
    for bad_sig in (raw_sig[:32], raw_sig[:63], raw_sig + b"\x00", _encode_der_sig(int.from_bytes(raw_sig[:32], "big"), int.from_bytes(raw_sig[32:], "big"))):
        candidate = f"{head}.{lic.b64e(bad_sig)}"
        assert lic.verify_token(candidate, keys, NOW)["code"] == "BAD_SIGNATURE_LENGTH"

    # Bit-flipped signature.
    flipped = bytearray(raw_sig)
    flipped[0] ^= 0x80
    assert lic.verify_token(f"{head}.{lic.b64e(bytes(flipped))}", keys, NOW)["code"] == "BAD_SIGNATURE"

    # Wrong curve / wrong key-type SPKI PEM rejected.
    wrong_oid_der = lic._tlv(
        0x30,
        lic._tlv(0x30, lic._tlv(0x06, bytes.fromhex("2a8648ce3d0201")) + lic._tlv(0x06, bytes.fromhex("2b81040022")))
        + lic._tlv(0x03, b"\x00\x04" + b"\x01" * 64),
    )
    wrong_pem = "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(wrong_oid_der).decode("ascii") + "\n-----END PUBLIC KEY-----\n"
    with pytest.raises(ValueError, match="P-256"):
        lic.parse_public_pem(wrong_pem)

    # 256 KB oversized token DoS rejected quickly without echo.
    huge = "VG1." + ("A" * 262_144) + "." + ("B" * 86)
    t0 = time.perf_counter()
    res = lic.verify_token(huge, keys, NOW)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    assert res["code"] == "MALFORMED" and elapsed_ms < 50.0

    # Null byte in token and in read_token never raises ValueError on Windows.
    assert lic.read_token("abc\x00def") == "abc\x00def"
    assert lic.verify_token("VG1.aa\x00bb.cc", keys, NOW)["code"] == "BAD_BASE64"
