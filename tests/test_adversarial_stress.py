"""Phase 5 adversarial fuzzing, ReDoS latency, boundary and ephemeral VG1 license stress tests."""
from __future__ import annotations

import http.client
import json
import random
import tempfile
import time
from pathlib import Path

import pytest

from veritas_gate.__main__ import main as cli_main
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, scan_text, tokenize_json, tokenize_text
from veritas_gate.licensing import offline_license as lic
from veritas_gate.tools import fulfill_order as fo

ROOT = Path(__file__).resolve().parents[1]


def _synth_sk() -> str:
    return "sk-" + "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f"


def _synth_aws() -> str:
    return "AKIA" + "Z9X8C7V6B5N4M3L2"


def test_1mb_malformed_and_deeply_nested_json_fuzz_seed42():
    rng = random.Random(42)
    alphabet = "abcTR0123456789{}[]\":,;@._-+=/\\ \n\t"
    chunk = "".join(rng.choice(alphabet) for _ in range(4096))
    payload_1mb = (chunk * 256) + ('{"a":' * 150) + '"leaf"' + ("}" * 150) + '{"broken": [1, 2,'
    assert len(payload_1mb) >= 1_000_000

    t0 = time.perf_counter()
    res_a = scan_text(payload_1mb)
    res_b = scan_text(payload_1mb)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    print(f"[STRESS veritas_gate] 1MB fuzz double scan: {elapsed_ms:.1f} ms")
    assert res_a.counts == res_b.counts

    vault = SessionVault()
    tok = tokenize_text(payload_1mb[:120_000], vault)
    assert isinstance(tok.text, str)

    deep_obj: object = {"secret": f"TR330006100519786457841326 {_synth_sk()}"}
    for i in range(120):
        deep_obj = {f"lvl{i}": deep_obj}
    cleaned, counts = tokenize_json(deep_obj, SessionVault())
    assert counts.get("IBAN", 0) >= 1 and counts.get("APIKEY", 0) >= 1
    assert "TR330006100519786457841326" not in json.dumps(cleaned)


def test_100kb_redos_regex_traps_under_250ms():
    traps = {
        "iban_zeros": "TR" + "0" * 100_000,
        "card_repeat": "4111 " * 20_000,
        "email_dots": ("a." * 25_000) + "@b." + ("c." * 500),
        "url_query": "https://example.invalid/?" + ("x=1&" * 25_000),
        "sk_flood": "sk-" + "a" * 100_000,
        "pem_header": ("-----BEGIN " + "A" * 80 + "-----\n") * 1000,
        "punct_flood": ("!@#$%^&*()_+-=[]{}|;':,.<>?/" * 3_600)[:100_000],
    }
    worst_name = ""
    worst_ms = 0.0
    for name, payload in traps.items():
        t0 = time.perf_counter()
        result = scan_text(payload)
        dt_ms = (time.perf_counter() - t0) * 1000
        if dt_ms > worst_ms:
            worst_ms = dt_ms
            worst_name = name
        assert isinstance(result.counts, dict)
        assert dt_ms < 250.0, f"ReDoS threshold exceeded on {name}: {dt_ms:.2f} ms"
        vault = SessionVault()
        masked = tokenize_text(payload, vault)
        assert detokenize_text(masked.text, vault) == payload
    print(f"[STRESS veritas_gate] 100KB ReDoS worst-case ({worst_name}): {worst_ms:.2f} ms")


def test_unicode_zwsp_homoglyph_rtl_obfuscation_roundtrip():
    iban = "TR330006100519786457841326"
    tckn = "10000000146"
    email = "ayse.yilmaz@sirket-ornek.com"
    api_key = _synth_sk()
    text = (
        f"\u200b\ufeff\u202e🔒 Güvenlik testi: {iban} \u200b TCKN {tckn} "
        f"Кириллица аео \u202c {email} ve {api_key} 🚀"
    )
    vault = SessionVault()
    masked = tokenize_text(text, vault)
    assert iban not in masked.text
    assert tckn not in masked.text
    assert email not in masked.text
    assert api_key not in masked.text
    assert detokenize_text(masked.text, vault) == text


def test_cli_traversal_nullbyte_and_http_boundaries(make_proxy):
    assert cli_main(["license", "verify", "../../etc/nonexistent_shadow.vg1"]) != 0
    assert cli_main(["license", "verify", "bad\x00token.vg1"]) != 0
    assert cli_main(["pack", "nonexistent\x00dir", "--out", "never.md"]) != 0

    proxy = make_proxy()
    for path in ("/../etc/passwd", "/api/health%00", "/api/health\x00"):
        conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=5)
        try:
            conn.putrequest("GET", path)
            conn.endheaders()
            resp = conn.getresponse()
            resp.read()
            assert 400 <= resp.status < 500, (path, resp.status)
        except (http.client.InvalidURL, ValueError, OSError):
            pass
        finally:
            conn.close()

    oversized = json.dumps({"messages": [{"role": "user", "content": "A" * (12 * 1024 * 1024)}]}).encode("utf-8")
    conn = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    try:
        conn.request("POST", "/v1/chat/completions", body=oversized, headers={"Content-Type": "application/json"})
        resp = conn.getresponse()
        resp.read()
        assert 400 <= resp.status < 500, resp.status
    except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError):
        pass
    finally:
        conn.close()

    status, _headers, data = proxy.request("GET", "/api/health")
    assert status == 200 and json.loads(data)["status"] == "ok"


def test_ephemeral_vg1_license_lifecycle_and_refusals():
    with pytest.raises(fo.RefusedError):
        fo.keygen(ROOT / "tmp_forbidden_keydir")

    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        key_dir = base / "keys"
        out_dir = base / "orders"
        kg = fo.keygen(key_dir)
        other_kg = fo.keygen(base / "other_keys")
        now = 1_760_000_000

        pilot_info = fo.issue(
            Path(kg["private_key"]),
            org="Pilot Corp",
            tier="pilot",
            seats=5,
            days=14,
            order_id="P-001",
            out_dir=out_dir,
            now=now,
        )
        team_info = fo.issue(
            Path(kg["private_key"]),
            org="Team Corp",
            tier="team",
            seats=25,
            days=30,
            order_id="T-001",
            out_dir=out_dir,
            now=now,
        )
        pub_point = lic.parse_public_pem(Path(kg["public_key"]).read_text(encoding="utf-8"))
        other_pub = lic.parse_public_pem(Path(other_kg["public_key"]).read_text(encoding="utf-8"))
        keys = {kg["kid"]: pub_point}

        pilot_tok = Path(pilot_info["license_file"]).read_text(encoding="utf-8").strip()
        team_tok = Path(team_info["license_file"]).read_text(encoding="utf-8").strip()

        ok_team = lic.verify_token(team_tok, keys, now=now + 60)
        assert ok_team["valid"] is True and ok_team["code"] == "VALID"
        assert lic.check_features(ok_team, {"enforce", "fpe", "pack"}) is None

        ok_pilot = lic.verify_token(pilot_tok, keys, now=now + 60)
        assert ok_pilot["valid"] is True
        assert lic.check_features(ok_pilot, {"export-siem", "aegis-seal"}) is not None
        assert lic.check_features(ok_pilot, {"enforce"}) is not None

        parts = team_tok.split(".")
        raw_payload = json.loads(lic.b64d(parts[1]).decode("utf-8"))
        raw_payload["tier"] = "enterprise"
        tampered = f"{parts[0]}.{lic.b64e(lic.canonical(raw_payload))}.{parts[2]}"
        assert lic.verify_token(tampered, keys, now=now + 60)["code"] == "BAD_SIGNATURE"

        bad_sig = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
        assert lic.verify_token(bad_sig, keys, now=now + 60)["code"] in {"BAD_SIGNATURE", "BAD_SIGNATURE_LENGTH"}
        assert lic.verify_token(team_tok, {other_kg["kid"]: other_pub}, now=now + 60)["code"] == "BAD_SIGNATURE"
        assert lic.verify_token(team_tok, keys, now=now + 31 * 86400)["code"] == "EXPIRED"

        priv_d = lic.parse_private_pem(Path(kg["private_key"]).read_text(encoding="utf-8"))
        wrong_product_tok = lic.sign_payload(
            priv_d,
            {
                "v": 1,
                "product": "other-product",
                "tier": "team",
                "kid": kg["kid"],
                "org": "X",
                "seats": 1,
                "iat": now,
                "exp": now + 3600,
            },
        )
        assert lic.verify_token(wrong_product_tok, keys, now=now + 10)["code"] == "WRONG_PRODUCT"
