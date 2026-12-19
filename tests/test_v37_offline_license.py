"""v3.7 offline VG1. licenses: pure-stdlib P-256 against the RFC 6979 vector and against `cryptography` (when installed), the attack matrix,
tier gating through `--require-license`, and the vendor tool's refusal to touch the repository."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path

import pytest

from veritas_gate.__main__ import main
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.licensing import offline_license as lic
from veritas_gate.tools import fulfill_order

ROOT = Path(__file__).resolve().parents[1]
NOW = 1_800_000_000


def make_key() -> tuple[int, tuple[int, int], str]:
    d = secrets.randbelow(lic.N - 1) + 1
    public = lic.public_from_private(d)
    return d, public, lic.key_id(public)


def payload_for(kid: str, **over) -> dict:
    base = {"v": 1, "product": "veritas-gate", "tier": "team", "kid": kid, "org": "Acme Ltd", "seats": 25, "iat": NOW - 10, "exp": NOW + 1000}
    base.update(over)
    return base


def flip_bit(token: str, part: int, bit: int = 0) -> str:
    parts = token.split(".")
    raw = bytearray(lic.b64d(parts[part]))
    raw[len(raw) // 2] ^= 1 << bit
    parts[part] = lic.b64e(bytes(raw))
    return ".".join(parts)


# ------------------------------------------------------------------------------------------------ known-answer and cross-library
def test_rfc6979_p256_sha256_sample_vector():
    d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
    ux = 0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6
    uy = 0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299
    r = 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716
    s = 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8
    assert lic.public_from_private(d) == (ux, uy)
    digest = hashlib.sha256(b"sample").digest()
    assert lic.ecdsa_verify((ux, uy), digest, r, s)
    assert not lic.ecdsa_verify((ux, uy), hashlib.sha256(b"Sample").digest(), r, s)
    assert not lic.ecdsa_verify((ux, uy), digest, r ^ 1, s) and not lic.ecdsa_verify((ux, uy), digest, r, s ^ 1)
    assert not lic.ecdsa_verify((ux, uy), digest, 0, s) and not lic.ecdsa_verify((ux, uy), digest, r, 0)
    assert not lic.ecdsa_verify((ux, uy), digest, lic.N, s) and not lic.ecdsa_verify((ux, uy), digest, r, lic.N + 5)
    assert not lic.ecdsa_verify((ux, uy + 1), digest, r, s)  # off the curve


def test_a_token_signed_by_the_cryptography_library_is_valid_in_pure_stdlib():
    ec = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ec")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.public_key().public_numbers()
    public = (numbers.x, numbers.y)
    kid = lic.key_id(public)
    body = f"VG1.{lic.b64e(lic.canonical(payload_for(kid)))}"
    r, s = decode_dss_signature(key.sign(body.encode("ascii"), ec.ECDSA(hashes.SHA256())))
    token = f"{body}.{lic.b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
    assert lic.verify_token(token, {kid: public}, NOW)["code"] == "VALID"
    # and the other way round: our PEM and our signatures are accepted by the library
    d, mine, my_kid = make_key()
    loaded = serialization.load_pem_private_key(lic.private_key_pem(d).encode("ascii"), password=None)
    assert loaded.public_key().public_numbers().x == mine[0]
    pub = serialization.load_pem_public_key(lic.public_key_pem(mine).encode("ascii"))
    ours = lic.sign_payload(d, payload_for(my_kid))
    head, _dot, sig = ours.rpartition(".")
    raw = lic.b64d(sig)
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    pub.verify(encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")), head.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    assert lic.parse_private_pem(lic.private_key_pem(d)) == d and lic.parse_public_pem(lic.public_key_pem(mine)) == mine
    exported = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode("ascii")
    assert lic.public_from_private(lic.parse_private_pem(exported)) == public


# ------------------------------------------------------------------------------------------------ attack matrix
def test_a_valid_token_and_every_tamper_gets_a_fixed_code():
    d, public, kid = make_key()
    keys = {kid: public}
    token = lic.sign_payload(d, payload_for(kid))
    good = lic.verify_token(token, keys, NOW)
    assert good["valid"] and good["code"] == "VALID" and good["payload"]["tier"] == "team"
    for part in (1, 2):
        for bit in (0, 3, 7):
            assert lic.verify_token(flip_bit(token, part, bit), keys, NOW)["code"] == "BAD_SIGNATURE", (part, bit)
    head = ".".join(token.split(".")[:2])
    for r, s in ((0, 5), (5, 0), (lic.N, 5), (5, lic.N), (lic.N + 1, lic.N + 1), (2**256 - 1, 2**256 - 1)):
        forged = f"{head}.{lic.b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"
        assert lic.verify_token(forged, keys, NOW)["code"] == "BAD_SIGNATURE", (r, s)
    assert lic.verify_token(token, {kid: (public[0], (public[1] + 1) % lic.P)}, NOW)["code"] == "BAD_KEY"
    assert lic.verify_token(token, {}, NOW)["code"] == "NO_KEY"
    other = make_key()
    assert lic.verify_token(token, {other[2]: other[1]}, NOW)["code"] == "BAD_SIGNATURE"


def test_expiry_wrong_product_wrong_kid_and_bad_tier_are_distinct_codes():
    d, public, kid = make_key()
    keys = {kid: public}
    cases = [(payload_for(kid, exp=NOW - 1), "EXPIRED"), (payload_for(kid, exp=None), "VALID"), (payload_for(kid, product="other"), "WRONG_PRODUCT"),
             (payload_for("0" * 16), "WRONG_KID"), (payload_for(kid, tier="gold"), "BAD_TIER"), (payload_for(kid, seats=0), "BAD_PAYLOAD"), (payload_for(kid, seats=True), "BAD_PAYLOAD"),
             (payload_for(kid, v=2), "BAD_PAYLOAD"), (payload_for(kid, org=""), "BAD_PAYLOAD"), (payload_for(kid, exp=1.5), "BAD_PAYLOAD"), ({"v": 1}, "BAD_PAYLOAD")]
    for payload, code in cases:
        assert lic.verify_token(lic.sign_payload(d, payload), keys, NOW)["code"] == code, payload
    spaced = f"VG1.{lic.b64e(json.dumps(payload_for(kid), sort_keys=True).encode('ascii'))}"  # signed, but not the canonical bytes
    r, s = lic.ecdsa_sign(d, hashlib.sha256(spaced.encode("ascii")).digest())
    assert lic.verify_token(f"{spaced}.{lic.b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}", keys, NOW)["code"] == "BAD_PAYLOAD"


@pytest.mark.parametrize("token,code", [("", "MALFORMED"), ("VG1.a", "MALFORMED"), ("VG2.a.b", "MALFORMED"), ("a.b.c.d", "MALFORMED"), ("VG1.@@.@@", "BAD_BASE64"),
                                        ("VG1..", "BAD_BASE64"), ("VG1.YQ.YQ", "BAD_SIGNATURE_LENGTH"), ("x" * 5000, "MALFORMED"), (None, "MALFORMED"), (12, "MALFORMED")])
def test_garbage_never_raises_and_never_echoes_the_input(token, code):
    _d, public, kid = make_key()
    result = lic.verify_token(token, {kid: public}, NOW)
    assert result["code"] == code and not result["valid"] and result["payload"] is None
    assert "x" * 50 not in json.dumps(result)


# ------------------------------------------------------------------------------------------------ CLI gating
@pytest.fixture
def vendor(tmp_path):
    d, public, kid = make_key()
    pub_pem = tmp_path / "pub.pem"
    pub_pem.write_text(lic.public_key_pem(public), encoding="utf-8")

    def issue(tier: str, **over) -> str:
        path = tmp_path / f"{tier}.vg1"
        over.setdefault("iat", int(time.time()) - 10)
        path.write_text(lic.sign_payload(d, payload_for(kid, tier=tier, exp=None, **over)) + "\n", encoding="utf-8")
        return str(path)

    return {"pub": str(pub_pem), "issue": issue, "d": d, "kid": kid}


def seed_db(tmp_path: Path) -> Path:
    sink = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    sink.observe({"messages": [{"content": "TR330006100519786457841326"}]}, "excel-copilot", "api.openai.com")
    sink.flush()
    sink.close()
    return tmp_path / "audit_ledger.db"


def test_export_siem_under_a_pilot_license_exits_2_and_writes_nothing_while_enterprise_passes(tmp_path, vendor, capsys):
    db, out = seed_db(tmp_path), tmp_path / "e.cef"
    base = ["export-siem", "--db", str(db), "--format", "cef", "--out", str(out), "--pub-key", vendor["pub"]]
    for tier in ("pilot", "team"):
        assert main([*base, "--require-license", vendor["issue"](tier)]) == 2 and not out.exists()
        assert "does not include: export-siem" in capsys.readouterr().err
    assert main([*base, "--require-license", vendor["issue"]("enterprise")]) == 0 and out.read_text(encoding="utf-8").startswith("CEF:0|")
    assert main([*base[:-2]]) == 0  # without --require-license nothing changes (v3.6.1 behaviour)


def test_pack_needs_team_and_fpe_needs_team_and_an_expired_or_missing_license_exits_2(tmp_path, vendor, capsys):
    repo = tmp_path / "r"
    repo.mkdir()
    (repo / "a.py").write_text("print(1)\n", encoding="utf-8")
    base = ["pack", str(repo), "--out", str(tmp_path / "p.md"), "--pub-key", vendor["pub"]]
    assert main([*base, "--require-license", vendor["issue"]("pilot")]) == 2 and not (tmp_path / "p.md").exists()
    assert main([*base, "--require-license", vendor["issue"]("team")]) == 0 and (tmp_path / "p.md").exists()
    expired = tmp_path / "old.vg1"
    expired.write_text(lic.sign_payload(vendor["d"], payload_for(vendor["kid"], iat=1, exp=5)), encoding="utf-8")
    capsys.readouterr()
    assert main([*base, "--require-license", str(expired)]) == 2 and "EXPIRED" in capsys.readouterr().err
    assert main([*base, "--require-license", str(tmp_path / "missing.vg1")]) == 2 and "MALFORMED" in capsys.readouterr().err


def test_serve_pilot_is_audit_only_and_the_a4_report_needs_enterprise_for_the_aegis_row(tmp_path, vendor, monkeypatch, capsys):
    started: list[object] = []
    monkeypatch.setattr("veritas_gate.__main__.serve", started.append)
    serve = ["serve", "--audit-db", str(tmp_path / "a.db"), "--pub-key", vendor["pub"], "--require-license", vendor["issue"]("pilot")]
    assert main([*serve, "--mode", "enforce"]) == 2 and started == []
    assert main(serve) == 2 and started == []  # the default mode redacts and forwards: that is not audit-only
    assert main([*serve, "--mode", "audit-only", "--redaction-mode", "fpe"]) == 2
    assert main([*serve, "--mode", "audit-only"]) == 0 and len(started) == 1
    team = ["serve", "--audit-db", str(tmp_path / "a.db"), "--pub-key", vendor["pub"], "--require-license", vendor["issue"]("team"), "--profile", "legal-nda"]
    assert main(team) == 0 and len(started) == 2
    db = seed_db(tmp_path)
    report = ["audit-report", "--db", str(db), "--out", str(tmp_path / "r.html"), "--pub-key", vendor["pub"]]
    assert main([*report, "--require-license", vendor["issue"]("pilot")]) == 0 and (tmp_path / "r.html").exists()
    assert main([*report, "--require-license", vendor["issue"]("pilot"), "--aegis-lock", str(tmp_path / "l.json")]) == 2
    capsys.readouterr()


def test_license_verify_and_status_commands(tmp_path, vendor, capsys):
    token_file = vendor["issue"]("team")
    assert main(["license", "verify", token_file, "--pub-key", vendor["pub"]]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown == {"valid": True, "code": "VALID", "tier": "team", "exp": None, "seats": 25, "features": sorted(lic.TIER_FEATURES["team"])}
    assert "Acme" not in json.dumps(shown) and Path(token_file).read_text(encoding="utf-8").strip() not in json.dumps(shown)
    assert main(["license", "verify", flip_bit(Path(token_file).read_text(encoding="utf-8").strip(), 1), "--pub-key", vendor["pub"]]) == 2
    assert json.loads(capsys.readouterr().out)["code"] == "BAD_SIGNATURE"
    assert main(["license", "status", "--license", token_file, "--pub-key", vendor["pub"]]) == 0 and json.loads(capsys.readouterr().out)["tier"] == "team"
    assert main(["license", "status", "--license", str(tmp_path / "none.vg1"), "--pub-key", vendor["pub"]]) == 0 and json.loads(capsys.readouterr().out)["code"] == "NO_LICENSE"
    assert main(["license", "verify"]) == 1


# ------------------------------------------------------------------------------------------------ vendor tool: never the repository
def test_keygen_and_issue_work_outside_the_repo_and_the_result_verifies_offline(tmp_path, capsys):
    keys, orders = tmp_path / "keys", tmp_path / "orders"
    assert fulfill_order.main(["keygen", "--out-dir", str(keys)]) == 0
    made = json.loads(capsys.readouterr().out)
    assert Path(made["private_key"]).is_file() and Path(made["public_key"]).is_file()
    assert fulfill_order.main(["issue", "--key-path", made["private_key"], "--org", "Acme Ltd", "--tier", "enterprise", "--seats", "25", "--days", "365",
                               "--order-id", "A-1001", "--out-dir", str(orders)]) == 0
    done = json.loads(capsys.readouterr().out)
    assert done["self_check"] == "VALID" and done["kid"] == made["kid"]
    text = Path(done["activation_text"]).read_text(encoding="utf-8")
    assert "[TR]" in text and "[EN]" in text and "license.vg1" in text and "Acme Ltd" in text
    assert main(["license", "verify", done["license_file"], "--pub-key", made["public_key"]]) == 0
    assert json.loads(capsys.readouterr().out)["tier"] == "enterprise"


def test_keygen_and_issue_refuse_anything_inside_the_repo_or_a_git_work_tree(tmp_path, capsys):
    inside = ROOT / "vendor_keys_must_not_exist"
    assert fulfill_order.main(["keygen", "--out-dir", str(inside)]) == 2 and not inside.exists()
    repo_key = ROOT / "nokey.pem"
    ok_out = tmp_path / "orders"
    args = ["--org", "Acme", "--tier", "pilot", "--seats", "1", "--order-id", "X1"]
    assert fulfill_order.main(["issue", "--key-path", str(repo_key), *args, "--out-dir", str(ok_out)]) == 2 and not ok_out.exists()
    assert fulfill_order.main(["keygen", "--out-dir", str(tmp_path / "k")]) == 0
    private = next((tmp_path / "k").glob("vg_private_*.pem"))
    assert fulfill_order.main(["issue", "--key-path", str(private), *args, "--out-dir", str(ROOT / "orders_must_not_exist")]) == 2 and not (ROOT / "orders_must_not_exist").exists()
    worktree = tmp_path / "w"
    (worktree / ".git").mkdir(parents=True)
    assert fulfill_order.main(["keygen", "--out-dir", str(worktree / "sub")]) == 2 and not (worktree / "sub").exists()
    assert fulfill_order.main(["issue", "--key-path", str(worktree / "k.pem"), *args, "--out-dir", str(ok_out)]) == 2
    err = capsys.readouterr().err
    assert "outside the repository" in err and "Traceback" not in err


@pytest.mark.parametrize("bad", [["--tier", "gold"], ["--order-id", "../x"], ["--seats", "0"], ["--days", "0"], ["--org", ""]])
def test_issue_rejects_bad_arguments_without_writing(tmp_path, bad):
    assert fulfill_order.main(["keygen", "--out-dir", str(tmp_path / "k")]) == 0
    private = next((tmp_path / "k").glob("vg_private_*.pem"))
    args = {"--org": "Acme", "--tier": "pilot", "--seats": "1", "--days": "30", "--order-id": "X1"}
    args.update(dict(zip(bad[::2], bad[1::2], strict=True)))
    flat = [item for pair in args.items() for item in pair]
    try:
        code = fulfill_order.main(["issue", "--key-path", str(private), *flat, "--out-dir", str(tmp_path / "o")])
    except SystemExit as exc:  # argparse rejects an unknown tier before any code runs
        code = exc.code
    assert code in (1, 2) and not (tmp_path / "o").exists()


def test_the_repository_holds_no_private_key_material():
    needle = "BEGIN EC " + "PRIVATE"
    skip = {".git", "artifacts", "__pycache__", ".pytest_cache", ".ruff_cache"}
    hits = []
    for folder, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in skip]
        for name in files:
            path = Path(folder) / name
            if path.suffix in {".py", ".md", ".json", ".txt", ".ps1", ".bat", ".toml", ".html", ".js", ".pem", ".key"} and needle in path.read_text(encoding="utf-8", errors="ignore"):
                hits.append(str(path.relative_to(ROOT)))
    assert hits == [] and not list(ROOT.rglob("*.pem")) and lic.EMBEDDED_PUBLIC_KEYS is not None
