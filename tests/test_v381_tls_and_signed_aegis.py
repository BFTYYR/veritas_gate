"""v3.8.1: native TLS for the fleet collector (ephemeral self-signed certificates) and the detached P-256 aegis.lock.sig/1 check."""
from __future__ import annotations

import datetime
import hashlib
import http.client
import json
import secrets
import ssl
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from veritas_gate.__main__ import main
from veritas_gate.audit import aegis_seal, aegis_sig, shadow_report
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.collector import schema
from veritas_gate.collector import server as collector_server
from veritas_gate.collector.client import CollectorClient
from veritas_gate.collector.store import FleetStore
from veritas_gate.licensing import offline_license as lic
from veritas_gate.proxy.llm_proxy import ProxyConfig, create_server

TOKEN = "fleet-token-0123456789abcdef"
IBAN = "TR330006100519786457841326"


# ------------------------------------------------------------------------------------------------ helpers
def make_cert(folder: Path, name: str) -> tuple[Path, Path]:
    """An ephemeral self-signed certificate for 127.0.0.1 / localhost (also its own CA), written under tmp_path only."""
    ec = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ec")
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"veritas-test-{name}")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, content_commitment=False, key_encipherment=False, data_encipherment=False,
                                         key_agreement=False, crl_sign=False, encipher_only=False, decipher_only=False), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256()))
    cert_path, key_path = folder / f"{name}.crt", folder / f"{name}.key"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    return cert_path, key_path


def audit_db_with_pii(tmp_path: Path) -> Path:
    sink = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    sink.observe({"messages": [{"content": f"hesap {IBAN}"}]}, "excel-copilot", "api.openai.com")
    sink.flush()
    sink.close()
    return tmp_path / "audit_ledger.db"


def rows_in(db: Path) -> int:
    return FleetStore(db).summary()["events"]


@pytest.fixture
def tls_collector(tmp_path):
    cert, key = make_cert(tmp_path, "server")
    context = collector_server.server_tls_context(str(cert), str(key))
    server, _app = collector_server.create_collector("127.0.0.1", 0, tmp_path / "fleet.db", TOKEN, tls=context)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    yield {"url": f"https://127.0.0.1:{server.server_address[1]}", "db": tmp_path / "fleet.db", "cert": cert, "key": key, "context": context}
    server.shutdown()
    server.server_close()
    worker.join(timeout=5)


# ------------------------------------------------------------------------------------------------ collector TLS
def test_https_ingest_passes_with_the_matching_ca_and_tls_12_is_the_floor(tls_collector, tmp_path):
    assert tls_collector["context"].minimum_version == ssl.TLSVersion.TLSv1_2
    sender = CollectorClient(tls_collector["url"], TOKEN, audit_db_with_pii(tmp_path), endpoint_id="eng-01", department="engineering", ca_path=str(tls_collector["cert"]))
    assert sender.push_once() is True
    sent = sender.status()["collector_sent"]
    assert sent >= 1 and rows_in(tls_collector["db"]) == sent and sender.status()["collector_dropped"] == 0
    assert sender.push_once() is True and rows_in(tls_collector["db"]) == sent
    raw = b"".join(path.read_bytes() for path in tmp_path.glob("fleet.db*"))
    assert IBAN.encode() not in raw


def test_a_real_https_request_negotiates_modern_tls_and_plain_http_to_the_same_port_fails_cleanly(tls_collector):
    parts = urlsplit(tls_collector["url"])
    context = ssl.create_default_context(cafile=str(tls_collector["cert"]))
    conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=10, context=context)
    try:
        conn.connect()
        version = conn.sock.version()
        conn.request("GET", "/v1/health")
        assert conn.getresponse().status == 200
        assert version in {"TLSv1.2", "TLSv1.3"}
    finally:
        conn.close()
    plain = http.client.HTTPConnection(parts.hostname, parts.port, timeout=5)
    try:
        with pytest.raises((ConnectionError, http.client.HTTPException, OSError)):
            plain.request("GET", "/v1/health")
            plain.getresponse().read()
    finally:
        plain.close()


def test_a_certificate_the_ca_does_not_match_is_refused_cleanly_and_nothing_is_written(tls_collector, tmp_path):
    other_cert, _other_key = make_cert(tmp_path, "other")
    db = audit_db_with_pii(tmp_path)
    for ca in (str(other_cert), None):  # a different CA, and the system trust store (which does not know the test certificate)
        sender = CollectorClient(tls_collector["url"], TOKEN, db, endpoint_id="eng-01", department="engineering", ca_path=ca)
        started = time.monotonic()
        assert sender.push_once() is False
        assert time.monotonic() - started < 10 and sender.status()["collector_dropped"] >= 1 and sender.status()["collector_sent"] == 0
    assert rows_in(tls_collector["db"]) == 0


def test_an_untrusted_https_collector_never_blocks_the_proxy(tls_collector, tmp_path):
    other_cert, _ = make_cert(tmp_path, "other")
    sender = CollectorClient(tls_collector["url"], TOKEN, audit_db_with_pii(tmp_path), endpoint_id="eng-01", department="engineering", ca_path=str(other_cert), interval=0.05)
    server, _app = create_server(ProxyConfig(port=0, ledger_path=tmp_path / "l.db", collector=sender))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    sender.start()
    base = urlsplit(f"http://127.0.0.1:{server.server_address[1]}")
    try:
        started = time.monotonic()
        for _ in range(5):
            conn = http.client.HTTPConnection(base.hostname, base.port, timeout=10)
            conn.request("POST", "/api/test-sanitize", json.dumps({"text": f"IBAN {IBAN}"}), {"Content-Type": "application/json"})
            assert conn.getresponse().status == 200
            conn.close()
        assert time.monotonic() - started < 5
        deadline = time.monotonic() + 15
        while sender.status()["collector_dropped"] == 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert sender.status()["collector_dropped"] >= 1 and rows_in(tls_collector["db"]) == 0
    finally:
        sender.stop()
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_bad_tls_arguments_exit_2_without_a_traceback(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VERITAS_COLLECTOR_TOKEN", TOKEN)
    good_cert, good_key = make_cert(tmp_path, "good")
    _wrong_cert, wrong_key = make_cert(tmp_path, "wrong")
    garbage = tmp_path / "garbage.pem"
    garbage.write_text("this is not a certificate", encoding="utf-8")
    base = ["collector-serve", "--host", "127.0.0.1", "--port", "0", "--db", str(tmp_path / "fleet.db")]
    cases = [["--tls-cert", str(garbage), "--tls-key", str(good_key)], ["--tls-cert", str(good_cert), "--tls-key", str(wrong_key)],
             ["--tls-cert", str(tmp_path / "missing.crt"), "--tls-key", str(good_key)], ["--tls-cert", str(good_cert)], ["--tls-key", str(good_key)],
             ["--tls-cert", str(good_cert), "--tls-key", str(tmp_path / "missing.key")]]
    for extra in cases:
        assert main([*base, *extra]) == 2
        err = capsys.readouterr().err
        assert "collector refused to start" in err and "Traceback" not in err
    assert not (tmp_path / "fleet.db").exists()  # refused before the database was touched
    with pytest.raises(ValueError, match="together"):
        collector_server.server_tls_context(str(good_cert), None)
    assert collector_server.server_tls_context(None, None) is None


def test_the_client_refuses_a_bad_ca_bundle_and_a_ca_for_plain_http(tmp_path):
    garbage = tmp_path / "ca.pem"
    garbage.write_text("nope", encoding="utf-8")
    with pytest.raises(ValueError, match="could not be loaded"):
        CollectorClient("https://127.0.0.1:1", TOKEN, tmp_path / "a.db", endpoint_id="e", department="d", ca_path=str(garbage))
    with pytest.raises(ValueError, match="https"):
        CollectorClient("http://127.0.0.1:1", TOKEN, tmp_path / "a.db", endpoint_id="e", department="d", ca_path=str(garbage))
    plain = CollectorClient("http://127.0.0.1:1", TOKEN, tmp_path / "a.db", endpoint_id="e", department="d")  # plain HTTP still works as before
    assert plain.status()["collector_dropped"] == 0


# ------------------------------------------------------------------------------------------------ aegis.lock.sig/1
def write_lock(path: Path, files: dict | None = None) -> Path:
    entry = {"size": 10, "capabilities": {}}
    seven = {"net": "high", "fs": None, "exec": None, "env": None, "crypto": None, "proc": None, "dyn": None}
    body = {"schema": "aegis.lock/1", "tool_version": "1.3.0", "subject": "demo",
            "files": files or {"a.py": {"sha256": "a" * 64, **entry}, "b.py": {"sha256": "b" * 64, **entry}},
            "graph": {"capability_levels": seven, "finding_keys": [], "mcp_tools": {}, "verdict": "ALLOW"}}
    seal = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
    path.write_text(json.dumps({**body, "seal": seal}, indent=2), encoding="utf-8")
    return path


def keypair(folder: Path, name: str) -> tuple[int, Path]:
    d = secrets.randbelow(lic.N - 1) + 1
    pem = folder / f"{name}_pub.pem"
    pem.write_text(lic.public_key_pem(lic.public_from_private(d)), encoding="utf-8")
    return d, pem


def sign_lock(lock: Path, d: int, out: Path) -> Path:
    out.write_text(json.dumps(aegis_sig.make_signature(d, json.loads(lock.read_text(encoding="utf-8"))["seal"])), encoding="utf-8")
    return out


@pytest.fixture
def signed(tmp_path):
    d, pub = keypair(tmp_path, "vendor")
    lock = write_lock(tmp_path / "aegis.lock.json")
    return {"d": d, "pub": pub, "lock": lock, "sig": sign_lock(lock, d, tmp_path / "aegis.lock.sig"), "dir": tmp_path}


def test_a_valid_lock_with_a_valid_signature_is_verified_signed(signed):
    result = aegis_sig.inspect_signed(signed["lock"], signed["sig"], signed["pub"])
    assert result["status"] == "VERIFIED_SIGNED" and result["kid"] == lic.key_id(lic.public_from_private(signed["d"])) and result["locked_files"] == 2 and result["verdict"] == "ALLOW"
    assert aegis_sig.verify_signed(signed["lock"], signed["sig"], signed["pub"]) == {k: result[k] for k in ("status", "locked_files", "capability_count", "seal_short")}


def test_without_a_signature_or_key_the_result_is_exactly_the_old_verified(signed):
    assert aegis_sig.inspect_signed(signed["lock"]) == aegis_seal.inspect_lock(signed["lock"]) and aegis_sig.inspect_signed(signed["lock"])["status"] == "VERIFIED"
    assert aegis_sig.inspect_signed(None, signed["sig"], signed["pub"])["status"] == "NOT_CONFIGURED"
    assert aegis_sig.inspect_signed(signed["dir"] / "nothing.json", signed["sig"], signed["pub"])["status"] == "NOT_CONFIGURED"


def test_a_key_without_a_signature_or_a_signature_without_a_key_is_tampered(signed):
    assert aegis_sig.inspect_signed(signed["lock"], None, signed["pub"])["status"] == "TAMPERED"  # a stripped signature must not downgrade to VERIFIED
    assert aegis_sig.inspect_signed(signed["lock"], signed["sig"], None)["status"] == "TAMPERED"
    assert aegis_sig.inspect_signed(signed["lock"], signed["dir"] / "gone.sig", signed["pub"])["status"] == "TAMPERED"
    assert aegis_sig.inspect_signed(signed["lock"], signed["sig"], signed["dir"] / "gone.pem")["status"] == "TAMPERED"


def test_a_re_sealed_attacker_lock_is_tampered_even_though_its_own_seal_is_valid(signed):
    evil = write_lock(signed["dir"] / "evil.lock.json", {"evil.py": {"sha256": "e" * 64, "size": 1, "capabilities": {}}})
    assert aegis_seal.inspect_lock(evil)["status"] == "VERIFIED"  # the keyless seal alone cannot tell
    assert aegis_sig.inspect_signed(evil, signed["sig"], signed["pub"])["status"] == "TAMPERED"
    d_attacker, _ = keypair(signed["dir"], "attacker")
    forged = sign_lock(evil, d_attacker, signed["dir"] / "attacker.sig")  # perfectly signed, but by the wrong key
    assert aegis_sig.inspect_signed(evil, forged, signed["pub"])["status"] == "TAMPERED"


def test_forged_flipped_or_malformed_signatures_are_tampered(signed):
    document = json.loads(signed["sig"].read_text(encoding="utf-8"))
    raw = bytearray(lic.b64d(document["signature"]))
    variants = []
    for index in (0, 31, 32, 63):
        flipped = bytearray(raw)
        flipped[index] ^= 1
        variants.append({**document, "signature": lic.b64e(bytes(flipped))})
    variants += [{**document, "signature": lic.b64e(bytes(64))}, {**document, "signature": lic.b64e(bytes(raw[:63]))}, {**document, "seal": "0" * 64},
                 {**document, "kid": "0" * 16}, {**document, "schema": "aegis.lock.sig/2"}, {**document, "extra": "x"}, {k: v for k, v in document.items() if k != "kid"},
                 {**document, "signature": "@@@"}, {**document, "signature": 5}]
    for number, variant in enumerate(variants):
        path = signed["dir"] / f"v{number}.sig"
        path.write_text(json.dumps(variant), encoding="utf-8")
        assert aegis_sig.inspect_signed(signed["lock"], path, signed["pub"])["status"] == "TAMPERED", variant
    for text in ("not json", "[]", "null", "x" * (aegis_sig.MAX_SIG_BYTES + 1)):
        path = signed["dir"] / "junk.sig"
        path.write_text(text, encoding="utf-8")
        assert aegis_sig.inspect_signed(signed["lock"], path, signed["pub"])["status"] == "TAMPERED"
    _, other_pub = keypair(signed["dir"], "other")
    assert aegis_sig.inspect_signed(signed["lock"], signed["sig"], other_pub)["status"] == "TAMPERED"
    private_like = signed["dir"] / "private.pem"
    private_like.write_text(lic.private_key_pem(signed["d"]), encoding="utf-8")
    assert aegis_sig.inspect_signed(signed["lock"], signed["sig"], private_like)["status"] == "TAMPERED"  # only a PUBLIC KEY PEM is accepted


def test_a_bad_lock_stays_tampered_whatever_the_signature_says(signed):
    raw = bytearray(signed["lock"].read_bytes())
    raw[raw.index(b"a" * 8)] = ord("c")
    signed["lock"].write_bytes(bytes(raw))
    assert aegis_sig.inspect_signed(signed["lock"], signed["sig"], signed["pub"])["status"] == "TAMPERED"


def test_the_signed_status_is_inside_the_a4_report_integrity_seal(signed, tmp_path):
    db = audit_db_with_pii(tmp_path)
    unsigned, signed_lock = aegis_sig.inspect_signed(signed["lock"]), aegis_sig.inspect_signed(signed["lock"], signed["sig"], signed["pub"])
    _page1, seal_unsigned = shadow_report.build(db, tmp_path / "u.html", supply_chain=unsigned)[0].read_text(encoding="utf-8"), shadow_report.build(db, tmp_path / "u2.html", supply_chain=unsigned)[1]
    out, seal_signed = shadow_report.build(db, tmp_path / "s.html", supply_chain=signed_lock)
    page = out.read_text(encoding="utf-8")
    assert seal_signed != seal_unsigned and 'data-state="VERIFIED_SIGNED"' in page and signed_lock["kid"] in page and "imzalı" in page
    assert shadow_report.aegis_block(signed_lock)["signer_kid"] == signed_lock["kid"] and "signer_kid" not in shadow_report.aegis_block(unsigned)
    tampered = aegis_sig.inspect_signed(signed["lock"], None, signed["pub"])
    assert shadow_report.build(db, tmp_path / "t.html", supply_chain=tampered)[1] not in {seal_signed, seal_unsigned}


def test_the_cli_reports_the_three_outcomes_for_audit_report(signed, tmp_path, capsys):
    db = audit_db_with_pii(tmp_path)
    base = ["audit-report", "--db", str(db), "--out", str(tmp_path / "r.html"), "--aegis-lock", str(signed["lock"])]
    assert main([*base, "--aegis-sig", str(signed["sig"]), "--aegis-pub-key", str(signed["pub"])]) == 0
    assert json.loads(capsys.readouterr().out)["supply_chain"] == "VERIFIED_SIGNED"
    assert main(base) == 0 and json.loads(capsys.readouterr().out)["supply_chain"] == "VERIFIED"
    assert main([*base, "--aegis-pub-key", str(signed["pub"])]) == 0 and json.loads(capsys.readouterr().out)["supply_chain"] == "TAMPERED"


def test_the_proxy_status_endpoint_serves_the_signed_status(signed, tmp_path):
    for sig, pub, expected in ((signed["sig"], signed["pub"], "VERIFIED_SIGNED"), (None, None, "VERIFIED"), (None, signed["pub"], "TAMPERED")):
        server, _app = create_server(ProxyConfig(port=0, ledger_path=tmp_path / "l.db", aegis_lock=signed["lock"], aegis_sig=sig, aegis_pub_key=pub))
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=10)
            conn.request("GET", "/api/audit-status")
            shown = json.loads(conn.getresponse().read())["supply_chain"]
            conn.close()
            assert shown["status"] == expected and set(shown) == {"status", "locked_files", "capability_count", "seal_short"}
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=5)


def test_fleet_accepts_and_counts_the_signed_status(tmp_path):
    assert "VERIFIED_SIGNED" in schema.AEGIS_STATUSES
    base = {"endpoint_id": "e1", "department": "d", "profile": "default", "app_name": "x", "target_host": "api.openai.com", "entity_type": "IBAN", "count": 1,
            "fingerprint_8": "a1b2c3d4", "severity": "high", "ts_utc": "2026-12-10T09:00:01Z"}
    events = [{**base, "aegis_status": "VERIFIED_SIGNED"}, {**base, "endpoint_id": "e2", "aegis_status": "VERIFIED"}, {**base, "endpoint_id": "e3", "aegis_status": "TAMPERED"}]
    store = FleetStore(tmp_path / "f.db")
    store.ingest(schema.validate_batch({"events": events}))
    assert store.summary()["aegis"] == {"verified": 2, "endpoints": 3, "pct": 66}


# ---- v3.8.2: the signature wire format is the one `aegis sign-lock` (aegis_detonator 1.6.1) really writes; layout spelled out literally, not via message_for
def _literal_aegis_document(d: int, seal: str, kid: str) -> dict:
    message = b"aegis.lock.sig/1\n" + ('{"kid":"' + kid + '","lock_schema":"aegis.lock/1","schema":"aegis.lock.sig/1","seal":"' + seal + '"}').encode("ascii")
    r, s = lic.ecdsa_sign(d, hashlib.sha256(message).digest())
    return {"alg": "ES256", "kid": kid, "lock_schema": "aegis.lock/1", "schema": "aegis.lock.sig/1", "seal": seal, "signature": lic.b64e(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}


def test_a_signature_in_the_real_aegis_sign_lock_layout_with_a_free_kid_label_is_verified_signed(signed):
    seal = json.loads(signed["lock"].read_text(encoding="utf-8"))["seal"]
    path = signed["dir"] / "real_layout.sig"
    path.write_text(json.dumps(_literal_aegis_document(signed["d"], seal, "release-2026"), sort_keys=True, indent=2) + "\n", encoding="utf-8")
    result = aegis_sig.inspect_signed(signed["lock"], path, signed["pub"])
    assert result["status"] == "VERIFIED_SIGNED" and result["kid"] == "release-2026"
    assert set(aegis_sig.make_signature(signed["d"], seal)) == {"alg", "kid", "lock_schema", "schema", "seal", "signature"}
    mine = aegis_sig.make_signature(signed["d"], seal, kid="release-2026")
    assert {k: v for k, v in mine.items() if k != "signature"} == {k: v for k, v in json.loads(path.read_text(encoding="utf-8")).items() if k != "signature"}
    for number, variant in enumerate(({"alg": "none"}, {"lock_schema": "aegis.lock/2"}, {"kid": "release 2026"}, {"kid": "x" * 65}, {"kid": "other-label"})):  # the kid is signed: a relabel breaks it
        bad = signed["dir"] / f"real_layout_bad{number}.sig"
        bad.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), **variant}), encoding="utf-8")
        assert aegis_sig.inspect_signed(signed["lock"], bad, signed["pub"])["status"] == "TAMPERED", variant
