"""SIEM export (OCSF 1.9.0 + CEF), provider allow-list, agent quotas and the offline benchmark."""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from tests.conftest import PROMPT, SECRETS
from veritas_gate.audit import siem_exporter
from veritas_gate.audit.ledger import Ledger
from veritas_gate.policy.budget_guard import QuotaTracker, provider_host_allowed
from veritas_gate.policy.rules import PolicyError, PolicyRules

ROOT = Path(__file__).resolve().parents[1]
CHAT = "/v1/chat/completions"
BODY = {"model": "m", "messages": [{"role": "user", "content": "hello there"}]}


def _ledger(tmp_path: Path) -> Ledger:
    ledger = Ledger(tmp_path / "siem.db")
    for action, counts in (("REDACTED", {"EMAIL": 2, "IBAN": 1}), ("BLOCKED", {"PEM": 1}), ("TOOL_POISONING", {"IDPI": 3}),
                           ("MCP_RUG_PULL_DETECTED", {}), ("EXFIL_BEACON", {"EXFIL": 1}), ("ALLOWED", {})):
        ledger.append(session_id="abc123", provider="openai", mode="REDACT_FORWARD", counts=counts, action=action)
    return ledger


# ---- OCSF 1.9.0 -------------------------------------------------------------------------------------------
def test_ocsf_events_carry_every_mandatory_field(tmp_path):
    ledger = _ledger(tmp_path)
    lines = siem_exporter.to_ocsf(ledger, "3.0.0").splitlines()
    rows = ledger.rows()
    assert len(lines) == len(rows) == 6
    for line, row in zip(lines, rows, strict=True):
        event = json.loads(line)
        assert event["class_uid"] == 2004 and event["category_uid"] == 2 and event["category_name"] == "Findings"
        assert event["class_name"] == "Detection Finding" and event["activity_id"] == 1 and event["type_uid"] == 200401
        assert event["metadata"]["version"] == "1.9.0" and event["metadata"]["product"]["name"] == "Veritas-Gate"
        assert event["finding_info"]["uid"] and event["finding_info"]["title"]
        assert event["severity_id"] in (1, 2, 3, 4, 5) and isinstance(event["time"], int) and event["time"] > 1_700_000_000_000
        assert event["unmapped"]["entry_hash"] == row["entry_hash"] and re.fullmatch(r"[0-9a-f]{64}", event["unmapped"]["entry_hash"])
    severities = {json.loads(line)["finding_info"]["types"][0]: json.loads(line)["severity_id"] for line in lines}
    assert severities["MCP_RUG_PULL_DETECTED"] == 5 and severities["BLOCKED"] == 4 and severities["ALLOWED"] == 1


def test_exports_contain_no_personal_data_after_real_traffic(make_proxy):
    proxy = make_proxy()
    assert proxy.request("POST", CHAT, {"model": "m", "messages": [{"role": "user", "content": PROMPT}]})[0] == 200
    for fmt in ("ocsf", "cef"):
        status, headers, body = proxy.request("GET", f"/api/export-siem?format={fmt}")
        assert status == 200 and body and "attachment" in headers["content-disposition"]
        assert not [v for v in SECRETS.values() if v.encode() in body]
    assert b"application/x-ndjson" in proxy.request("GET", "/api/export-siem?format=ocsf")[1]["content-type"].encode()
    assert proxy.request("GET", "/api/export-siem?format=xml")[0] == 400


# ---- CEF --------------------------------------------------------------------------------------------------
def test_cef_lines_have_the_arcsight_header_and_an_extension(tmp_path):
    for line in siem_exporter.to_cef(_ledger(tmp_path)).splitlines():
        header = re.split(r"(?<!\\)\|", line, maxsplit=7)
        assert header[0] == "CEF:0" and header[1:4] == ["VeritasGate", "VeritasGate", "3.0"] and len(header) == 8
        assert header[6].isdigit() and 0 <= int(header[6]) <= 10
        assert "rt=" in header[7] and "externalId=" in header[7] and "act=" in header[7]


def test_cef_escapes_pipe_equals_backslash_and_newlines():
    row = {"seq": 7, "ts": "2026-12-07T10:00:00.123Z", "session_id": "s1", "provider": "a|b=c\\d\ne", "policy_mode": "REDACT_FORWARD",
           "entity_counts_json": "{}", "action": "BLOCKED", "prev_hash": "0" * 64, "entry_hash": "f" * 64}
    line = siem_exporter.cef_line(row)
    assert "cs1=a|b\\=c\\\\d\\ne" in line and "\n" not in line
    assert siem_exporter._cef_header("x|y\\z") == "x\\|y\\\\z"
    assert "rt=1796637600123" in line


# ---- provider allow-list ----------------------------------------------------------------------------------
def test_unlisted_provider_host_gets_403_and_nothing_reaches_the_upstream(make_proxy, upstream):
    proxy = make_proxy(policy=PolicyRules.from_dict({"allowed_upstream_hosts": ["api.openai.com"]}))
    status, _, body = proxy.request("POST", CHAT, BODY)
    assert status == 403 and json.loads(body)["error"]["type"] == "VERITAS_PROVIDER_DENIED"
    assert upstream.requests == []
    assert "PROVIDER_DENIED" in [row["action"] for row in Ledger(proxy.config.ledger_path).rows()]


def test_listed_provider_host_is_allowed(make_proxy, upstream):
    proxy = make_proxy(policy=PolicyRules.from_dict({"allowed_upstream_hosts": ["127.0.0.1", "API.openai.com"]}))
    assert proxy.request("POST", CHAT, BODY)[0] == 200 and len(upstream.requests) == 1


def test_allowlist_helper_treats_an_empty_list_as_no_restriction():
    assert provider_host_allowed(None, "https://anything.example")
    assert provider_host_allowed(PolicyRules.from_dict({}), "https://anything.example")
    assert not provider_host_allowed(PolicyRules.from_dict({"allowed_upstream_hosts": ["a.example"]}), "https://b.example")


# ---- quotas -----------------------------------------------------------------------------------------------
def test_request_quota_returns_429_after_the_limit_and_upstream_sees_only_allowed_calls(make_proxy, upstream):
    proxy = make_proxy(policy=PolicyRules.from_dict({"agent_quotas": {"support-bot": {"max_requests_per_hour": 2}}}))
    proxy.app.quotas = QuotaTracker(lambda: 7200)
    bot = {"X-Veritas-Agent": "support-bot"}
    assert [proxy.request("POST", CHAT, BODY, bot)[0] for _ in range(2)] == [200, 200]
    status, _, body = proxy.request("POST", CHAT, BODY, bot)
    assert status == 429 and json.loads(body)["error"]["type"] == "VERITAS_QUOTA_EXCEEDED" and len(upstream.requests) == 2
    assert proxy.request("POST", CHAT, BODY)[0] == 200  # other agents have no quota
    assert "QUOTA_EXCEEDED" in [row["action"] for row in Ledger(proxy.config.ledger_path).rows()]


def test_payload_quota_returns_429_for_an_oversized_request(make_proxy, upstream):
    proxy = make_proxy(policy=PolicyRules.from_dict({"agent_quotas": {"*": {"max_payload_bytes": 300}}}))
    assert proxy.request("POST", CHAT, BODY)[0] == 200
    big = {"model": "m", "messages": [{"role": "user", "content": "x" * 400}]}
    status, _, body = proxy.request("POST", CHAT, big)
    assert status == 429 and "payload" in json.loads(body)["error"]["message"] and len(upstream.requests) == 1


def test_hourly_window_is_a_fixed_clock_hour_and_fully_deterministic():
    clock = {"now": 3600 * 10 + 5}
    tracker = QuotaTracker(lambda: clock["now"])
    rules = PolicyRules.from_dict({"agent_quotas": {"bot": {"max_requests_per_hour": 3}}})
    assert [tracker.check(rules, "bot", 1).allowed for _ in range(4)] == [True, True, True, False]
    clock["now"] = 3600 * 10 + 3599  # same hour: still refused
    assert not tracker.check(rules, "bot", 1).allowed
    clock["now"] = 3600 * 11  # next hour: counter starts again
    verdict = tracker.check(rules, "bot", 1)
    assert verdict.allowed and verdict.used == 1 and verdict.limit == 3
    assert tracker.check(rules, "other", 1).allowed  # no quota configured for others


@pytest.mark.parametrize("bad", [
    {"agent_quotas": {"bot": {"max_requests_per_hour": 1.5}}},
    {"agent_quotas": {"bot": {"max_requests_per_hour": True}}},
    {"agent_quotas": {"bot": {"max_requests_per_hour": 0}}},
    {"agent_quotas": {"bot": {"tokens": 5}}},
    {"agent_quotas": {"bot": {}}},
    {"allowed_upstream_hosts": ["https://api.openai.com"]},
    {"allowed_upstream_hosts": ["*.openai.com"]},
])
def test_invalid_budget_policies_are_rejected(bad):
    with pytest.raises(PolicyError) as refused:
        PolicyRules.from_dict(bad)
    assert str(refused.value)


# ---- CLI --------------------------------------------------------------------------------------------------
def _cli(tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "--ledger", str(tmp_path / "cli.db"), *args], cwd=ROOT, capture_output=True, timeout=120, check=False)


def test_cli_export_siem_writes_both_formats(tmp_path):
    Ledger(tmp_path / "cli.db").append(session_id="s1", provider="openai", mode="REDACT_FORWARD", counts={"EMAIL": 1}, action="REDACTED")
    ocsf, cef = tmp_path / "out.jsonl", tmp_path / "out.cef"
    assert _cli(tmp_path, "export-siem", "--format", "ocsf", "--out", str(ocsf)).returncode == 0
    assert _cli(tmp_path, "export-siem", "--format", "cef", "--out", str(cef)).returncode == 0
    assert json.loads(ocsf.read_text(encoding="utf-8").splitlines()[0])["metadata"]["version"] == "1.9.0"
    assert cef.read_text(encoding="utf-8").startswith("CEF:0|VeritasGate|VeritasGate|3.0|")


def test_bench_json_has_the_expected_structure_and_is_reproducible(tmp_path):
    done = _cli(tmp_path, "bench", "--requests", "50", "--json")
    assert done.returncode == 0, done.stderr.decode()
    report = json.loads(done.stdout)
    assert report["requests"] == 50 and report["round_trip_mismatches"] == 0 and report["ledger_chain_ok"] is True
    assert report["environment"]["network_used"] is False and report["throughput_req_per_s"] > 0 and report["entities_masked"] >= 50
    for stage in ("tokenize", "detokenize", "ledger_append", "total_per_request"):
        stat = report["latency_ms"][stage]
        assert 0 < stat["p50"] <= stat["p95"] <= stat["p99"] <= stat["max"]
    again = json.loads(_cli(tmp_path, "bench", "--requests", "50", "--json").stdout)
    assert again["entities_masked"] == report["entities_masked"]
