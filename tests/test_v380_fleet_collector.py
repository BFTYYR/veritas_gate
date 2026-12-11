"""v3.8.0 fleet collector: three endpoints over a real loopback server, HMAC + rate-limit walls, the raw-PII gate, opt-in sender, fleet A4 report, site contact slot."""
from __future__ import annotations

import http.client
import json
import re
import sqlite3
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import urlsplit

import pytest

from veritas_gate.__main__ import main
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.collector import fleet_report, schema
from veritas_gate.collector import server as collector_server
from veritas_gate.collector.client import CollectorClient
from veritas_gate.collector.server import FailureLimiter, create_collector, sign
from veritas_gate.collector.store import FleetStore, seal_of
from veritas_gate.proxy.llm_proxy import ProxyConfig, create_server
from veritas_gate.tools import render_site

ROOT = Path(__file__).resolve().parents[1]
TOKEN = "fleet-token-0123456789abcdef"
TCKN = "10000000146"
IBAN = "TR330006100519786457841326"
API_KEY = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
EMAIL = "ayse.yilmaz@sirket-ornek.com"
FIXED = datetime(2026, 12, 11, 9, 0, tzinfo=UTC)
FLEET = (("eng-01", "engineering", "agency-code", "VERIFIED", "SOURCE_CODE", "high", 4), ("legal-02", "legal", "legal-nda", "VERIFIED", "CONTRACT_CLAUSE", "high", 3),
         ("finance-03", "finance", "finance-kvkk", "TAMPERED", "IBAN", "high", 9))


def event(endpoint: str = "eng-01", department: str = "engineering", profile: str = "default", entity: str = "IBAN", count: int = 2, severity: str = "high",
          aegis: str = "NOT_CONFIGURED", fingerprint: str = "a1b2c3d4", stamp: str = "2026-12-10T09:00:01Z", app: str = "excel-copilot", host: str = "api.openai.com") -> dict:
    return {"endpoint_id": endpoint, "department": department, "profile": profile, "app_name": app, "target_host": host, "entity_type": entity, "count": count,
            "fingerprint_8": fingerprint, "severity": severity, "ts_utc": stamp, "aegis_status": aegis}


def fleet_events() -> list[dict]:
    return [event(ep, dept, prof, entity=entity, aegis=aegis, count=n, severity=sev, fingerprint=f"{index:08x}", stamp=f"2026-12-10T09:00:0{index}Z", app=f"app-{ep}")
            for index, (ep, dept, prof, aegis, entity, sev, n) in enumerate(FLEET, start=1)]


def call(base: str, method: str, path: str, body: bytes | None = None, headers: dict | None = None) -> tuple[int, dict]:
    parts = urlsplit(base)
    conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=10)
    try:
        conn.request(method, path, body, headers or {})
        reply = conn.getresponse()
        raw = reply.read()
        return reply.status, json.loads(raw) if raw else {}
    finally:
        conn.close()


def post(base: str, payload: object, token: str = TOKEN, signature: str | None = None, bearer: str | None = None) -> tuple[int, dict]:
    body = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {bearer if bearer is not None else token}", "X-Veritas-Signature": signature or sign(token, body)}
    return call(base, "POST", "/v1/ingest", body, headers)


@pytest.fixture
def collector(tmp_path):
    server, app = create_collector("127.0.0.1", 0, tmp_path / "fleet.db", TOKEN, FailureLimiter(max_failures=5, window=60.0))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    yield {"base": f"http://127.0.0.1:{server.server_address[1]}", "db": tmp_path / "fleet.db", "app": app}
    server.shutdown()
    server.server_close()
    worker.join(timeout=5)


def rows_in(db: Path) -> int:
    with sqlite3.connect(db) as conn:
        return conn.execute("SELECT COUNT(*) FROM fleet_events").fetchone()[0]


def db_bytes(db: Path) -> bytes:
    return b"".join(path.read_bytes() for path in sorted(db.parent.glob(db.name + "*")))


# ------------------------------------------------------------------------------------------------ three endpoints -> fleet report
def test_three_endpoints_ingest_then_the_fleet_a4_report_is_sealed_and_clean(collector, tmp_path):
    status, answer = post(collector["base"], {"events": fleet_events()})
    assert status == 200 and answer == {"accepted": 3, "duplicates": 0}
    assert post(collector["base"], {"events": fleet_events()})[1] == {"accepted": 0, "duplicates": 3}  # a retry never double counts
    status, summary = call(collector["base"], "GET", "/v1/fleet-summary", None, {"Authorization": f"Bearer {TOKEN}"})
    assert status == 200 and summary["endpoints"] == 3 and summary["leaks"] == 16 and isinstance(summary["score"], int) and 0 <= summary["score"] <= 100
    assert summary["aegis"] == {"verified": 2, "endpoints": 3, "pct": 66}
    assert summary["departments"][0]["name"] == "finance" and len(summary["departments"]) == 3 == len(summary["top_endpoints"])
    out, seal, shown = fleet_report.build(collector["db"], tmp_path / "fleet_a4.html", FIXED)
    page = out.read_text(encoding="utf-8")
    assert shown == summary and seal == seal_of(summary) and seal in page and "2/3" in page and f'{summary["score"]}/100' in page
    for name in ("eng-01", "legal-02", "finance-03", "finance", "engineering", "legal"):
        assert name in page
    assert "<script" not in page.lower() and "style=" not in page and "http://" not in page and "https://" not in page and "innerHTML" not in page
    assert re.search(r"<h1>[^<]{6,}</h1>", page) and page.count("<h1>") == 1 and 'class="btn"' in page
    forged = page.replace(f'{summary["score"]}/100', "1/100", 1)
    assert seal_of({**summary, "score": 1}) != seal and forged != page
    again, seal_again, _ = fleet_report.build(collector["db"], tmp_path / "again.html", FIXED)
    assert seal_again == seal and again.read_bytes() == out.read_bytes()
    for raw in (TCKN, IBAN, API_KEY, EMAIL):
        assert raw not in page and raw.encode() not in db_bytes(collector["db"])


def test_the_fleet_score_is_an_integer_and_an_empty_fleet_is_zero(tmp_path):
    store = FleetStore(tmp_path / "empty.db")
    empty = store.summary()
    assert empty["score"] == 0 and empty["endpoints"] == 0 and empty["aegis"] == {"verified": 0, "endpoints": 0, "pct": 0}
    page, _seal = fleet_report.render(empty, FIXED)
    assert "kayıt yok" in page and "0/100" in page
    store.ingest(schema.validate_batch({"events": fleet_events()}))
    full = store.summary()
    assert all(isinstance(full[key], int) for key in ("score", "leaks", "events", "endpoints"))


def test_fleet_report_cli(collector, tmp_path, capsys):
    post(collector["base"], {"events": fleet_events()})
    assert main(["fleet-report", "--db", str(collector["db"]), "--out", str(tmp_path / "r.html")]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["endpoints"] == 3 and len(shown["seal_sha256"]) == 64 and (tmp_path / "r.html").is_file()
    assert main(["fleet-report", "--db", str(tmp_path / "none.db"), "--out", str(tmp_path / "x.html")]) == 1 and not (tmp_path / "x.html").exists()


# ------------------------------------------------------------------------------------------------ wall 1: authentication and rate limit
def test_wrong_token_wrong_signature_or_no_credentials_is_401_and_writes_nothing(collector):
    base = collector["base"]
    body = json.dumps({"events": [event()]}).encode()
    assert post(base, {"events": [event()]}, bearer="nope-nope-nope-nope")[0] == 401
    assert post(base, {"events": [event()]}, signature="sha256=" + "0" * 64)[0] == 401
    assert post(base, {"events": [event()]}, signature=sign("another-token-0123456789", body))[0] == 401
    assert call(base, "POST", "/v1/ingest", body, {"Content-Type": "application/json"})[0] == 401
    assert call(base, "GET", "/v1/fleet-summary")[0] == 401
    assert rows_in(collector["db"]) == 0


def test_brute_force_gets_429_and_even_the_right_token_waits(collector):
    base = collector["base"]
    for _ in range(5):
        assert post(base, {"events": [event()]}, bearer="wrong-wrong-wrong-wrong")[0] == 401
    assert post(base, {"events": [event()]}, bearer="wrong-wrong-wrong-wrong")[0] == 429
    assert post(base, {"events": [event()]})[0] == 429
    assert call(base, "GET", "/v1/fleet-summary", None, {"Authorization": f"Bearer {TOKEN}"})[0] == 429
    assert rows_in(collector["db"]) == 0


def test_the_failure_limiter_forgets_after_its_window():
    clock = [0.0]
    limiter = FailureLimiter(max_failures=2, window=10.0, clock=lambda: clock[0])
    limiter.fail("a")
    limiter.fail("a")
    assert limiter.locked("a") and not limiter.locked("b")
    clock[0] = 11.0
    assert not limiter.locked("a")


def test_a_short_token_is_refused_at_start(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("VERITAS_COLLECTOR_TOKEN", "short")
    assert collector_server.serve_collector("127.0.0.1", 0, tmp_path / "f.db", "VERITAS_COLLECTOR_TOKEN") == 2
    assert "at least 16" in capsys.readouterr().err and not (tmp_path / "f.db").exists()


# ------------------------------------------------------------------------------------------------ wall 2: raw PII
@pytest.mark.parametrize("hidden", [
    ("app_name", IBAN), ("department", TCKN), ("endpoint_id", API_KEY), ("target_host", EMAIL), ("app_name", "x " + IBAN + " y"),
])
def test_raw_pii_hidden_in_a_field_is_400_raw_pii_rejected_with_zero_rows_and_zero_bytes(collector, hidden):
    field, value = hidden
    good = event(endpoint="eng-01")
    bad = {**event(endpoint="legal-02"), field: value}
    status, answer = post(collector["base"], {"events": [good, bad]})
    assert status == 400 and answer == {"error": {"type": "RAW_PII_REJECTED"}}
    assert rows_in(collector["db"]) == 0  # the good event next to it is refused too: a batch is all or nothing
    assert value.encode() not in db_bytes(collector["db"]) and value not in json.dumps(answer)


@pytest.mark.parametrize("packet", [
    {"events": [{**event(), "note": "free text"}]}, {"events": [event()], "comment": "free text"}, {"events": [{**event(), "message": TCKN}]},
    {"events": [{**event(), "extra": {"nested": IBAN}}]}, {"events": [event()], EMAIL: 1},
])
def test_fields_outside_the_schema_are_refused_as_raw_pii(collector, packet):
    status, answer = post(collector["base"], packet)
    assert status == 400 and answer["error"]["type"] == "RAW_PII_REJECTED" and rows_in(collector["db"]) == 0
    assert b"free text" not in db_bytes(collector["db"])


@pytest.mark.parametrize("packet", [
    {"events": []}, {"events": "x"}, [], {"events": [event(severity="catastrophic")]}, {"events": [event(count=0)]}, {"events": [event(count=True)]},
    {"events": [event(entity="NOPE")]}, {"events": [event(profile="nope")]}, {"events": [event(aegis="maybe")]}, {"events": [event(fingerprint="XYZ")]},
    {"events": [event(stamp="yesterday")]}, {"events": [event(app="has space")]}, {"events": [{k: v for k, v in event().items() if k != "count"}]},
    {"events": [event()] * (schema.MAX_EVENTS + 1)},
])
def test_malformed_packets_are_schema_invalid(collector, packet):
    status, answer = post(collector["base"], packet)
    assert status == 400 and answer == {"error": {"type": "SCHEMA_INVALID"}} and rows_in(collector["db"]) == 0


def test_bad_json_and_oversized_bodies_are_refused(collector):
    base = collector["base"]
    assert post(base, b"{not json")[0] == 400
    assert post(base, b"x" * (collector_server.MAX_BODY + 10))[0] == 413
    assert call(base, "GET", "/v1/nothing")[0] == 404 and call(base, "GET", "/v1/health")[0] == 200


# ------------------------------------------------------------------------------------------------ opt-in sender
def audit_db_with_pii(tmp_path: Path) -> Path:
    sink = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    sink.observe({"messages": [{"content": f"musteri {TCKN} hesap {IBAN} posta {EMAIL}"}]}, "excel-copilot", "api.openai.com")
    sink.flush()
    sink.close()
    return tmp_path / "audit_ledger.db"


def test_the_sender_delivers_the_local_zero_pii_rows_once_and_never_resends(collector, tmp_path):
    db = audit_db_with_pii(tmp_path)
    sender = CollectorClient(collector["base"], TOKEN, db, endpoint_id="eng-01", department="engineering", profile="default", aegis_status=lambda: "VERIFIED")
    assert sender.push_once() is True
    sent = sender.status()["collector_sent"]
    assert sent >= 1 and rows_in(collector["db"]) == sent and sender.status()["collector_dropped"] == 0
    assert sender.push_once() is True and rows_in(collector["db"]) == sent
    for raw in (TCKN, IBAN, EMAIL):
        assert raw.encode() not in db_bytes(collector["db"])


def test_a_closed_collector_never_blocks_the_proxy_and_only_counts_drops(tmp_path):
    db = audit_db_with_pii(tmp_path)
    sender = CollectorClient("http://127.0.0.1:9", TOKEN, db, endpoint_id="eng-01", department="engineering", interval=0.05)
    server, _app = create_server(ProxyConfig(port=0, ledger_path=tmp_path / "l.db", collector=sender))
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    sender.start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        started = time.monotonic()
        for _ in range(5):
            status, answer = call(base, "POST", "/api/test-sanitize", json.dumps({"text": f"IBAN {IBAN}"}).encode(), {"Content-Type": "application/json"})
            assert status == 200 and "sanitized" in answer
        assert time.monotonic() - started < 5
        deadline = time.monotonic() + 10
        while sender.status()["collector_dropped"] == 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        shown = call(base, "GET", "/api/audit-status")[1]["collector"]
        assert shown["collector_dropped"] >= 1 and shown["collector_sent"] == 0
    finally:
        sender.stop()
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)


def test_a_rejected_poison_batch_is_dropped_once_and_does_not_block_the_rest(collector, tmp_path):
    db = audit_db_with_pii(tmp_path)
    sender = CollectorClient(collector["base"], "wrong-wrong-wrong-wrong-wrong", db, endpoint_id="eng-01", department="engineering")
    assert sender.push_once() is False and sender.status()["collector_dropped"] >= 1 and rows_in(collector["db"]) == 0


def test_without_collector_url_there_is_no_sender_and_no_network(tmp_path, monkeypatch, capsys):
    started: list[object] = []
    monkeypatch.setattr("veritas_gate.__main__.serve", started.append)

    def forbidden(*_args, **_kwargs):
        raise AssertionError("a CollectorClient was built without --collector-url")

    monkeypatch.setattr("veritas_gate.__main__.CollectorClient", forbidden)
    assert main(["serve", "--mode", "audit-only", "--audit-db", str(tmp_path / "a.db"), "--port", "0"]) == 0
    assert len(started) == 1 and started[0].collector is None
    capsys.readouterr()
    monkeypatch.undo()
    monkeypatch.setattr("veritas_gate.__main__.serve", started.append)
    monkeypatch.delenv("VERITAS_COLLECTOR_TOKEN", raising=False)
    assert main(["serve", "--audit-db", str(tmp_path / "a.db"), "--collector-url", "http://127.0.0.1:9"]) == 1
    assert "collector refused" in capsys.readouterr().err
    assert main(["serve", "--audit-db", str(tmp_path / "a.db"), "--collector-url", "ftp://x"]) == 1


@pytest.mark.parametrize("url", ["", "file:///etc/passwd", "http://user:pw@host/", "javascript:1"])
def test_collector_urls_must_be_plain_http_without_credentials(tmp_path, url):
    with pytest.raises(ValueError, match="http"):
        CollectorClient(url, TOKEN, tmp_path / "a.db", endpoint_id="e", department="d")
    assert not (tmp_path / "a.db").exists()


# ------------------------------------------------------------------------------------------------ site contact slot
def test_render_site_injects_only_a_real_address_and_never_touches_the_source(tmp_path, capsys):
    source_before = (ROOT / "site" / "index.html").read_bytes()
    assert render_site.main(["--out-dir", str(tmp_path / "plain")]) == 0
    assert (tmp_path / "plain" / "index.html").read_bytes() == source_before and b"mailto:" not in source_before
    assert render_site.main(["--out-dir", str(tmp_path / "mail"), "--contact-email", "satis@firma-ornek.com"]) == 0
    page = (tmp_path / "mail" / "index.html").read_text(encoding="utf-8")
    assert 'href="mailto:satis@firma-ornek.com"' in page and "<script" not in page and "style=" not in page and page.count("mailto:") == 1
    assert (ROOT / "site" / "index.html").read_bytes() == source_before
    capsys.readouterr()
    for bad in ("not-an-email", 'a"b@c.com', "a b@c.com", "a@b", "a..b@c.com", "<x>@c.com"):
        assert render_site.main(["--out-dir", str(tmp_path / "bad"), "--contact-email", bad]) == 2
    assert not (tmp_path / "bad").exists()
    assert render_site.main(["--out-dir", str(ROOT / "site"), "--contact-email", "a@b.co"]) == 2
