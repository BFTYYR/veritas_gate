"""v3.5: five sector policy profiles and the read-only AEGIS supply-chain seal reader.

`default` must behave exactly like v3.4; every other profile turns on exactly its own detectors; an unknown profile name exits with code 3
and no traceback; a lock is VERIFIED, TAMPERED (one byte is enough) or NOT_CONFIGURED, and neither the lock's file names nor any raw value
reaches the A4 page, the status endpoint or the cockpit. No screenshot is written or opened.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from playwright.sync_api import sync_playwright

from veritas_gate.audit import aegis_seal, shadow_report
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.audit.compliance_report import percentile
from veritas_gate.engine.detectors import ALL_KINDS, LLM_RISK_KINDS, detect
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, tokenize_text
from veritas_gate.policy.profiles import EXIT_BAD_PROFILE, PROFILE_NAMES, PROFILES, ProfileError, get_profile
from veritas_gate.proxy.llm_proxy import screen_body

LATER = datetime.now(UTC) + timedelta(minutes=5)
REPO = Path(__file__).resolve().parents[1]

PEM = "-----BEGIN " "PRIVATE KEY-----\n" + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" * 4 + "\n-----END PRIVATE KEY-----"
JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4ifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
SAMPLES = {
    "PEM": PEM,
    "JWT": "Authorization: Bearer " + JWT,
    "APIKEY": "anahtar " + "sk-" "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f",
    "IBAN": "IBAN TR330006100519786457841326",
    "CARD": "kart 4111 1111 1111 1111",
    "TCKN": "TCKN 10000000146",
    "EMAIL": "ayse.yilmaz@sirket-ornek.com",
    "PHONE": "tel +90 532 123 45 67",
    "SOURCE_CODE": "def charge(customer, total):\n    ledger = open_ledger(customer)\n    return ledger.post(total)\n",
    "CONTRACT_CLAUSE": ("GİZLİLİK SÖZLEŞMESİ\nİşbu sözleşme Taraflar arasında akdedilmiştir. Taraf 1: Örnek Yazılım A.Ş., Vergi No: 1234567890, "
                        "Ticaret Sicil No: 445566. İhlal halinde cezai şart olarak ödenecek bedel yazıyla belirtilmiştir."),
    "AMOUNT": "tutar 125.000,00 TL",
    "REF": "Fatura FTR-2026-004812",
}
CLEAN = "Merhaba, toplantı 14:30'da, oda B-2, hedef 2026."


def _kinds(text: str, profile_name: str = "default") -> set[str]:
    return {item.kind for item in detect(text, enterprise_kinds=True, kinds=get_profile(profile_name).kinds)}


def _body(text: str) -> dict:
    return {"model": "gpt-test", "messages": [{"role": "user", "content": text}]}


# ------------------------------------------------------------------------------------------------ profiles
def test_every_sample_is_detected_as_its_own_kind_without_a_profile():
    for kind, text in SAMPLES.items():
        assert kind in {item.kind for item in detect(text, enterprise_kinds=True)}, kind
    assert set(SAMPLES) | {"CUSTOM"} == set(ALL_KINDS)


@pytest.mark.parametrize("name", [name for name in PROFILE_NAMES if name != "default"])
def test_each_profile_triggers_exactly_its_own_detectors(name):
    profile = get_profile(name)
    for kind, text in SAMPLES.items():
        assert (kind in _kinds(text, name)) == (kind in profile.active_kinds), (name, kind)
    assert _kinds(CLEAN, name) == set()


def test_profile_contents_match_the_four_sector_briefs():
    agency, legal, finance, strict = (get_profile(n) for n in ("agency-code", "legal-nda", "finance-kvkk", "strict-all"))
    assert {"SOURCE_CODE", "REF", "PEM", "JWT", "APIKEY", "IBAN", "TCKN", "EMAIL", "PHONE"} <= set(agency.active_kinds)
    assert {"AMOUNT", "CONTRACT_CLAUSE"}.isdisjoint(agency.active_kinds) and agency.redaction == "fpe"
    assert set(legal.active_kinds) == {"CONTRACT_CLAUSE", "TCKN", "IBAN", "AMOUNT", "REF"}
    assert set(finance.active_kinds) == {"TCKN", "IBAN", "CARD", "AMOUNT", "REF"} and finance.mode == "AUDIT_ONLY" and finance.office_airlock
    assert strict.active_kinds == ALL_KINDS and strict.mode == "BLOCK_ON_LEAK" and strict.stopping_kinds == frozenset(ALL_KINDS)
    assert all(p.stopping_kinds <= frozenset(p.active_kinds) or p.kinds is None for p in PROFILES.values() if p.name != "default")


def test_default_profile_is_the_v34_behaviour_byte_for_byte():
    profile = get_profile("default")
    assert profile.kinds is None and profile.mode is None and profile.redaction is None and profile.stopping_kinds == LLM_RISK_KINDS
    assert get_profile(None) is profile
    for text in (*SAMPLES.values(), CLEAN, " ".join(SAMPLES.values())):
        assert detect(text, enterprise_kinds=True, kinds=profile.kinds) == detect(text, enterprise_kinds=True)
        for mode in ("REDACT_FORWARD", "BLOCK_ON_LEAK", "AUDIT_ONLY"):
            with_profile = screen_body(_body(text), mode, SessionVault("token"), None, kinds=profile.kinds, stop_kinds=profile.stopping_kinds)
            plain = screen_body(_body(text), mode, SessionVault("token"), None)
            assert with_profile[1:] == plain[1:]


def test_an_unknown_profile_name_is_rejected_with_the_valid_names():
    with pytest.raises(ProfileError) as caught:
        get_profile("sirket-x")
    assert all(name in str(caught.value) for name in PROFILE_NAMES)


@pytest.mark.parametrize("argv", [["serve", "--profile", "nope"], ["audit-report", "--profile", "nope", "--out", "unused.html"]])
def test_the_cli_rejects_an_unknown_profile_with_exit_code_three_and_no_traceback(argv):
    done = subprocess.run([sys.executable, "-B", "-m", "veritas_gate", *argv], capture_output=True, text=True, timeout=60, cwd=REPO, check=False)
    assert done.returncode == EXIT_BAD_PROFILE == 3
    assert "unknown profile" in done.stderr and "Traceback" not in done.stderr and done.stdout == ""


@pytest.mark.parametrize("name", ["legal-nda", "agency-code", "strict-all"])
def test_enforce_blocks_only_what_the_profile_stops_and_forwards_nothing_blocked(make_proxy, upstream, name):
    profile = get_profile(name)
    proxy = make_proxy(mode="BLOCK_ON_LEAK", profile=name)
    for kind, text in SAMPLES.items():
        before = len(upstream.requests)
        status = proxy.request("POST", "/v1/chat/completions", _body(text))[0]
        if kind in profile.stopping_kinds:
            assert status != 200 and len(upstream.requests) == before, (name, kind, status)
        elif kind not in profile.active_kinds:
            assert status == 200 and len(upstream.requests) == before + 1, (name, kind, status)  # not in this profile: untouched, forwarded
            body = upstream.requests[-1]["body"]
            assert json.loads(body)["messages"][0]["content"] == text, (name, kind)


def test_a_company_custom_rule_still_fires_under_a_narrow_profile():
    from veritas_gate.policy.rules import PolicyRules

    rules = PolicyRules.from_dict({"custom_patterns": [{"name": "proje", "pattern": r"PRJ-[0-9]{4}"}]})
    hits = {item.kind for item in detect("kod PRJ-1234", rules, enterprise_kinds=True, kinds=get_profile("legal-nda").kinds)}
    assert "CUSTOM" in hits


def test_fpe_round_trip_holds_under_every_profile():
    for name in PROFILE_NAMES:
        profile = get_profile(name)
        text = " | ".join(SAMPLES.values())
        vault = SessionVault("fpe")
        result = tokenize_text(text, vault, enterprise_kinds=True, kinds=profile.kinds)
        assert detokenize_text(result.text, vault) == text, name
        assert set(result.counts) <= set(profile.active_kinds), name


# ------------------------------------------------------------------------------------------------ AEGIS seal reader
def _write_lock(path: Path, files: dict | None = None, levels: dict | None = None, schema: str = "aegis.lock/1") -> Path:
    entry = {"size": 10, "capabilities": {}}  # the frozen aegis.lock/1 shape: the fixture now carries every required field
    seven = {"net": "high", "fs": None, "exec": None, "env": None, "crypto": None, "proc": None, "dyn": None}
    body = {"schema": schema, "tool_version": "1.3.0", "subject": "demo",
            "files": files if files is not None else {"modul_gizli_ad.py": {"sha256": "a" * 64, **entry}, "ikinci_gizli_ad.py": {"sha256": "b" * 64, **entry}},
            "graph": {"capability_levels": levels if levels is not None else seven, "finding_keys": [], "mcp_tools": {}, "verdict": "ALLOW"}}
    seal = hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
    path.write_text(json.dumps({**body, "seal": seal}, indent=2), encoding="utf-8")
    return path


def test_a_valid_lock_is_verified_with_counts_and_a_short_seal(tmp_path):
    lock = _write_lock(tmp_path / "aegis.lock.json")
    result = aegis_seal.verify_lock(lock)
    assert result["status"] == "VERIFIED" and result["locked_files"] == 2 and result["capability_count"] == 1
    assert len(result["seal_short"]) == 12 and set(result) == {"status", "locked_files", "capability_count", "seal_short"}


def test_changing_one_byte_of_the_lock_makes_it_tampered(tmp_path):
    lock = _write_lock(tmp_path / "aegis.lock.json")
    raw = bytearray(lock.read_bytes())
    index = raw.index(b"a" * 8)
    raw[index] = ord("c")
    lock.write_bytes(bytes(raw))
    assert aegis_seal.verify_lock(lock)["status"] == "TAMPERED"


def test_a_missing_or_unset_lock_is_not_configured_and_never_creates_a_file(tmp_path):
    ghost = tmp_path / "yok" / "aegis.lock.json"
    assert aegis_seal.verify_lock(ghost) == {"status": "NOT_CONFIGURED", "locked_files": 0, "capability_count": 0, "seal_short": ""}
    assert aegis_seal.verify_lock(None)["status"] == "NOT_CONFIGURED" and not ghost.parent.exists()


@pytest.mark.parametrize("payload", [b"", b"{", b"[]", b"null", b'{"schema":"aegis.lock/1"}', b"\xff\xfe\x00", b'{"schema":"x","files":{},"graph":{},"seal":"0"}',
                                      b"[" * 100_000])
def test_garbage_is_tampered_with_no_traceback_and_no_file_name(tmp_path, payload):
    lock = tmp_path / "gizli_klasor_adi.json"
    lock.write_bytes(payload)
    result = aegis_seal.verify_lock(lock)
    assert result["status"] == "TAMPERED" and "gizli_klasor_adi" not in json.dumps(result)


def test_the_wrong_schema_is_tampered_even_with_a_correct_seal(tmp_path):
    assert aegis_seal.verify_lock(_write_lock(tmp_path / "l.json", schema="other/1"))["status"] == "TAMPERED"


def test_the_reader_is_pure_standard_library_and_never_imports_aegis():
    source = (REPO / "veritas_gate" / "audit" / "aegis_seal.py").read_text(encoding="utf-8")
    assert "aegis_detonator" not in source and "maskdock" not in source
    imports = [line.split()[1].split(".")[0] for line in source.splitlines() if line.startswith(("import ", "from "))]
    assert set(imports) <= {"__future__", "hashlib", "json", "pathlib"}


@pytest.fixture
def audit_sink(tmp_path):
    made = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    yield made
    made.close()


def test_the_a4_report_and_status_endpoint_show_the_lock_state_without_names_or_alarm_when_not_configured(make_proxy, audit_sink, tmp_path):
    good = _write_lock(tmp_path / "good.json")
    bad = _write_lock(tmp_path / "bad.json")
    bad.write_text(bad.read_text(encoding="utf-8").replace("a" * 64, "c" + "a" * 63), encoding="utf-8")
    pages = {}
    for label, lock in (("VERIFIED", good), ("TAMPERED", bad), ("NOT_CONFIGURED", None)):
        proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=audit_sink, aegis_lock=lock, profile="finance-kvkk")
        status, _headers, data = proxy.request("GET", "/api/audit-status")
        info = json.loads(data)
        assert status == 200 and info["supply_chain"]["status"] == label and info["profile"] == "finance-kvkk"
        assert "modul_gizli_ad" not in data.decode("utf-8")
        page = proxy.request("GET", "/api/shadow-report")[2].decode("utf-8")
        pages[label] = page
        assert "Supply-Chain Lock Status" in page and "modul_gizli_ad" not in page and "style=" not in page.split("</style>")[1]
    assert "ALARM" in pages["TAMPERED"] and "lock-row tampered" in pages["TAMPERED"]
    assert "ALARM" not in pages["VERIFIED"] and "ALARM" not in pages["NOT_CONFIGURED"] and "lock-row tampered" not in pages["NOT_CONFIGURED"]
    assert "Doğrulandı" in pages["VERIFIED"]
    out, seal_without = shadow_report.build(audit_sink.path, tmp_path / "a.html", now=LATER)
    _out, seal_with = shadow_report.build(audit_sink.path, tmp_path / "b.html", now=LATER, supply_chain=aegis_seal.verify_lock(bad))
    assert seal_with != seal_without  # v3.6 final: the AEGIS status is part of the sealed report (was: not part of the seal)
    assert out.read_text(encoding="utf-8").count("Supply-Chain Lock Status") == 0  # no lock summary given: v3.4 page unchanged


def test_the_cockpit_source_stays_free_of_inline_styles_and_inner_html():
    web = REPO / "veritas_gate" / "web"
    assert "style=" not in (web / "index.html").read_text(encoding="utf-8")
    script = (web / "app.js").read_text(encoding="utf-8")
    assert "innerHTML" not in script and "outerHTML" not in script and "insertAdjacentHTML" not in script


# ------------------------------------------------------------------------------------------------ latency and browser
def test_proxy_path_latency_p50_stays_under_one_and_a_half_ms_over_500_requests_for_default_and_strict_all():
    messages = [" | ".join(SAMPLES.values()), f"Fatura {SAMPLES['REF']} {SAMPLES['AMOUNT']}", "Merhaba, toplantı 14:30'da, oda B-2.", SAMPLES["SOURCE_CODE"]]
    for name in ("default", "strict-all"):
        profile, samples = get_profile(name), []
        for index in range(500):
            vault, text = SessionVault("fpe"), messages[index % len(messages)]
            started = time.perf_counter_ns()
            result = tokenize_text(text, vault, enterprise_kinds=True, kinds=profile.kinds)
            restored = detokenize_text(result.text, vault)
            samples.append((time.perf_counter_ns() - started) / 1e6)
            assert restored == text
        p50, p99 = percentile(samples, 50), percentile(samples, 99)
        assert p50 < 1.5, (name, p50, p99)


VIEWPORTS = {"mobile-390x844": (390, 844), "desktop-1440x900": (1440, 900)}


@pytest.fixture(scope="module")
def browser():
    with sync_playwright() as pw:
        engine = pw.chromium.launch()
        yield engine
        engine.close()


@pytest.mark.parametrize("label", list(VIEWPORTS))
@pytest.mark.parametrize("state", ["VERIFIED", "TAMPERED", "NOT_CONFIGURED"])
def test_cockpit_card_and_a4_row_render_each_lock_state_without_overflow_console_error_or_external_request(browser, make_proxy, audit_sink, tmp_path, label, state):
    lock = None
    if state != "NOT_CONFIGURED":
        lock = _write_lock(tmp_path / "aegis.lock.json")
        if state == "TAMPERED":
            lock.write_text(lock.read_text(encoding="utf-8").replace("b" * 64, "d" + "b" * 63), encoding="utf-8")
    proxy = make_proxy(mode="AUDIT_ONLY", audit_sink=audit_sink, aegis_lock=lock, profile="strict-all")
    out, _seal = shadow_report.build(audit_sink.path, tmp_path / "rapor.html", now=LATER, supply_chain=aegis_seal.verify_lock(lock))
    width, height = VIEWPORTS[label]
    context = browser.new_context(viewport={"width": width, "height": height}, device_scale_factor=1)
    page, seen = context.new_page(), {"console_errors": [], "external": []}
    page.on("console", lambda msg: seen["console_errors"].append(msg.text) if msg.type == "error" else None)
    page.on("request", lambda req: seen["external"].append(req.url) if not req.url.startswith(("file:", "data:", "about:", "http://127.0.0.1")) else None)
    try:
        page.goto(f"http://127.0.0.1:{proxy.port}/")
        page.wait_for_selector("#audit-profile:text-is('strict-all')")  # same-tick update of profile and lock fields; a selector wait needs no eval (CSP)
        assert page.inner_text("#lock-status") == state and page.inner_text("#audit-profile") == "strict-all"
        wanted = {"VERIFIED": "ok", "TAMPERED": "tamper", "NOT_CONFIGURED": "idle"}[state]
        assert page.get_attribute("#lock-row", "data-state") == wanted
        for url in (f"http://127.0.0.1:{proxy.port}/", out.as_uri()):
            page.goto(url)
            page.wait_for_load_state("load")
            metrics = page.evaluate("({sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth})")
            assert metrics["sw"] <= metrics["cw"], (url, metrics)
        assert ("ALARM" in page.inner_text("body")) == (state == "TAMPERED")
        assert seen["console_errors"] == [] and seen["external"] == [], seen
    finally:
        context.close()
