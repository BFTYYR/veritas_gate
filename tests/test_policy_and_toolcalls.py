"""Deep tool_calls / tool_use tokenization, company policy, per-agent modes, fail_closed and measured latency."""
from __future__ import annotations

import json
import re
import sqlite3
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import veritas_gate.proxy.llm_proxy as llm_proxy
from tests.conftest import RunningProxy
from veritas_gate.engine.tokenizer import SessionVault, detokenize_json, tokenize_json
from veritas_gate.policy.rules import PolicyError, PolicyRules, check_pattern

IBAN = "TR330006100519786457841326"
PHONE = "+90 532 123 45 67"
CARD = "4111 1111 1111 1111"
PEM = "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEAxyz\nabcDEF123\n-----END RSA " + "PRIVATE KEY-----"
RAW = (IBAN, PHONE, CARD, "MIIEowIBAAKCAQEAxyz", "532 123 45 67")


class ToolEchoUpstream:
    """Answers every request with the tool-call blocks it was sent, so the client-side restore can be checked byte for byte."""

    def __init__(self) -> None:
        self.requests: list[dict] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, format, *args):
                outer.requests.append({"log": format % args})

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.requests.append({"path": self.path, "body": raw})
                body = json.loads(raw.decode("utf-8"))
                if self.path == "/v1/messages":
                    blocks = [b for m in body["messages"] if isinstance(m["content"], list) for b in m["content"] if b.get("type") in ("tool_use", "tool_result")]
                    reply = {"role": "assistant", "content": blocks}
                else:
                    calls = [c for m in body["messages"] for c in m.get("tool_calls", [])]
                    reply = {"choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": calls}, "finish_reason": "tool_calls"}]}
                data = json.dumps(reply, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    @property
    def bodies(self) -> list[bytes]:
        return [r["body"] for r in self.requests if "body" in r]

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def echo():
    server = ToolEchoUpstream()
    yield server
    server.close()


@pytest.fixture
def proxy_for(echo, tmp_path):
    started: list[RunningProxy] = []

    def factory(upstream=None, **overrides) -> RunningProxy:
        running = RunningProxy(upstream or echo, tmp_path / f"ledger{len(started)}.db", **overrides)
        started.append(running)
        return running

    yield factory
    for running in started:
        running.close()


def _assert_clean(raw: bytes) -> None:
    text = raw.decode("utf-8")
    for value in RAW:
        assert value not in text, value


# ------------------------------------------------------------------ OpenAI tool_calls
def test_openai_tool_call_arguments_string_stays_valid_json_and_round_trips(proxy_for, echo):
    arguments = {"iban": IBAN, "note": f"tel {PHONE}", "pem": PEM, "amount": "12.500 TL", "n": 3}
    request = {"model": "m", "messages": [
        {"role": "assistant", "content": None, "tool_calls": [{"id": "call_1", "type": "function", "function": {"name": "transfer", "arguments": json.dumps(arguments)}}]},
        {"role": "tool", "tool_call_id": "call_1", "content": f"Hesap {IBAN} bulundu"},
    ]}
    status, _, raw = proxy_for().request("POST", "/v1/chat/completions", request)
    assert status == 200
    (sent,) = echo.bodies
    _assert_clean(sent)
    forwarded = json.loads(sent)
    wire_arguments = forwarded["messages"][0]["tool_calls"][0]["function"]["arguments"]
    assert isinstance(wire_arguments, str) and json.loads(wire_arguments)["n"] == 3  # still a JSON document inside the string
    assert "«VG:IBAN:01»" in wire_arguments and "12.500 TL" in wire_arguments and "VG:IBAN:01" in forwarded["messages"][1]["content"]
    restored = json.loads(raw)["choices"][0]["message"]["tool_calls"][0]["function"]["arguments"]
    assert json.loads(restored) == arguments  # PEM newlines and all, restored into valid JSON


def test_clean_tool_call_arguments_are_forwarded_byte_for_byte(proxy_for, echo):
    arguments = json.dumps({"query": "weather in Ankara", "units": "metric"}, indent=2)
    request = {"model": "m", "messages": [{"role": "assistant", "tool_calls": [{"id": "c", "type": "function", "function": {"name": "w", "arguments": arguments}}]}]}
    assert proxy_for().request("POST", "/v1/chat/completions", request)[0] == 200
    assert json.loads(echo.bodies[0])["messages"][0]["tool_calls"][0]["function"]["arguments"] == arguments


# ------------------------------------------------------------------ Anthropic tool_use / tool_result
def test_anthropic_tool_use_input_and_tool_result_are_deeply_tokenized_and_restored(proxy_for, echo):
    tool_input = {"iban": IBAN, "nested": {"cards": [CARD, "toplantı 07.12.2026"], "contact": {"phone": PHONE}}}
    request = {"model": "m", "max_tokens": 64, "messages": [
        {"role": "assistant", "content": [{"type": "tool_use", "id": "tu1", "name": "pay", "input": tool_input}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "tu1", "content": [{"type": "text", "text": f"Konto {IBAN} / {PHONE}"}]}]},
    ]}
    status, _, raw = proxy_for().request("POST", "/v1/messages", request)
    assert status == 200
    _assert_clean(echo.bodies[0])
    wire = json.loads(echo.bodies[0])
    assert wire["messages"][0]["content"][0]["input"]["nested"]["cards"][1] == "toplantı 07.12.2026"
    assert "VG:CARD:01" in wire["messages"][0]["content"][0]["input"]["nested"]["cards"][0]
    blocks = json.loads(raw)["content"]
    assert blocks[0]["input"] == tool_input
    assert blocks[1]["content"][0]["text"] == f"Konto {IBAN} / {PHONE}"


def test_structural_helpers_directly():
    vault = SessionVault()
    inner = json.dumps({"k": IBAN})
    clean, counts = tokenize_json({"arguments": inner, "plain": "metin"}, vault)
    assert counts == {"IBAN": 1} and json.loads(clean["arguments"]) == {"k": "«VG:IBAN:01»"}
    assert detokenize_json(clean, vault) == {"arguments": json.dumps({"k": IBAN}, separators=(",", ":")), "plain": "metin"}


# ------------------------------------------------------------------ policy rules
def test_exact_terms_match_case_insensitively_on_word_boundaries():
    rules = PolicyRules.from_dict({"exact_terms": ["Operation Falcon", "Proje Karakartal"]})
    assert [d.value for d in rules.find("we run OPERATION falcon and operation Falcon.")] == ["OPERATION falcon", "operation Falcon"]
    assert rules.find("Falconer and Operation Falconry") == []
    assert [d.kind for d in rules.find("proje karakartal")] == ["CUSTOM"]


def test_custom_patterns_and_describe_never_reveal_terms():
    rules = PolicyRules.from_dict({"exact_terms": ["Gizli Ad"], "custom_patterns": [{"name": "ticket", "pattern": r"VG-\d{5}"}], "agents": {"Support-Bot": "BLOCK_ON_LEAK"}})
    assert [d.value for d in rules.find("bkz vg-12345 ve VG-99999")] == ["vg-12345", "VG-99999"]
    assert rules.describe() == {"exact_terms": 1, "custom_patterns": 1, "agents": {"support-bot": "BLOCK_ON_LEAK"}, "allowed_binaries": [], "allowed_upstream_hosts": [], "agent_quotas": {}}
    assert "Gizli Ad" not in json.dumps(rules.describe())
    assert rules.mode_for("SUPPORT-BOT", "AUDIT_ONLY") == "BLOCK_ON_LEAK" and rules.mode_for("bad agent!", "AUDIT_ONLY") == "AUDIT_ONLY" and rules.mode_for(None, "AUDIT_ONLY") == "AUDIT_ONLY"


@pytest.mark.parametrize("pattern", [r"(a+)+$", r"(a|aa)+", r"(.*)*x", r"(\w+\s?)*", r"(x+x+)+y", r"(a*)*", r"(\d+)(\1)", "a*", "x?", "a" * 201, r"a{1,100000}", "(", "[a-"])
def test_dangerous_or_invalid_patterns_are_rejected_at_load(pattern):
    with pytest.raises(PolicyError) as refused:
        check_pattern(pattern)
    assert str(refused.value)


@pytest.mark.parametrize("pattern", [r"VG-\d{5}", r"(?:ABC|DEF)-\d{3}", r"\bPRJ[A-Z]{3}\b", r"[A-Z]{2}\d{6}", r"kod-\w{4,12}"])
def test_ordinary_patterns_are_accepted(pattern):
    assert isinstance(check_pattern(pattern), re.Pattern)


def test_malformed_policy_files_are_refused(tmp_path):
    for payload in ('{"exact_terms": "x"}', '{"agents": {"bot": "YOLO"}}', '{"custom_patterns": [{"pattern": "a"}]}', "[1]", "{not json"):
        target = tmp_path / "p.json"
        target.write_text(payload, encoding="utf-8")
        with pytest.raises(PolicyError):
            PolicyRules.load(target)
    target.write_text('{"exact_terms": ["' + "x" * 300000 + '"]}', encoding="utf-8")
    with pytest.raises(PolicyError):
        PolicyRules.load(target)
    target.write_text('﻿{"exact_terms": ["Kod Adı"]}', encoding="utf-8")
    assert PolicyRules.load(target).exact_terms == ("Kod Adı",)


# ------------------------------------------------------------------ policy in the proxy
def _chat(text: str) -> dict:
    return {"model": "m", "messages": [{"role": "user", "content": text}]}


def test_company_code_name_is_masked_blocked_or_restored_by_mode(make_proxy, upstream):
    rules = PolicyRules.from_dict({"exact_terms": ["Proje Karakartal"]})
    status, _, raw = make_proxy(policy=rules).request("POST", "/v1/chat/completions", _chat("Bugün PROJE KARAKARTAL toplantısı var"))
    assert status == 200 and b"KARAKARTAL" not in upstream.requests[0]["body"] and b"VG:CUSTOM:01" in upstream.requests[0]["body"]
    assert "PROJE KARAKARTAL" in json.loads(raw)["choices"][0]["message"]["content"]
    blocked = make_proxy(policy=rules, mode="BLOCK_ON_LEAK").request("POST", "/v1/chat/completions", _chat("Proje Karakartal bütçesi"))
    assert blocked[0] == 403 and len(upstream.requests) == 1


def test_x_veritas_agent_header_selects_the_mode(make_proxy, upstream):
    rules = PolicyRules.from_dict({"agents": {"support-bot": "BLOCK_ON_LEAK", "dev-agent": "REDACT_FORWARD"}})
    proxy = make_proxy(policy=rules, mode="AUDIT_ONLY")
    prompt = _chat(f"IBAN {IBAN}")
    assert proxy.request("POST", "/v1/chat/completions", prompt, {"X-Veritas-Agent": "support-bot"})[0] == 403 and upstream.requests == []
    assert proxy.request("POST", "/v1/chat/completions", prompt, {"X-Veritas-Agent": "dev-agent"})[0] == 200
    assert IBAN.encode() not in upstream.requests[0]["body"]
    assert proxy.request("POST", "/v1/chat/completions", prompt)[0] == 200 and IBAN.encode() in upstream.requests[1]["body"]  # no header: default AUDIT_ONLY
    assert proxy.request("POST", "/v1/chat/completions", prompt, {"X-Veritas-Agent": "x y; DROP"})[0] == 200 and IBAN.encode() in upstream.requests[2]["body"]
    policy = json.loads(proxy.request("GET", "/api/policy")[2])
    assert policy["policy"]["agents"]["support-bot"] == "BLOCK_ON_LEAK" and policy["fail_closed"] is True


# ------------------------------------------------------------------ fail_closed
def test_ledger_failure_returns_503_and_nothing_leaves_when_fail_closed(make_proxy, upstream, monkeypatch):
    proxy = make_proxy(fail_closed=True)

    def broken(**_: object) -> int:
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(proxy.app.ledger, "append", broken)
    status, _, raw = proxy.request("POST", "/v1/chat/completions", _chat(f"IBAN {IBAN}"))
    assert status == 503 and json.loads(raw)["error"]["type"] == "veritas_gate_unavailable" and upstream.requests == []
    assert IBAN not in raw.decode()


def test_tokenizer_failure_returns_503_when_fail_closed_and_forwards_when_open(make_proxy, upstream, monkeypatch):
    def broken(*_: object, **__: object):
        raise ValueError("detector crashed")

    monkeypatch.setattr(llm_proxy, "screen_body", broken)
    assert make_proxy(fail_closed=True).request("POST", "/v1/chat/completions", _chat(f"IBAN {IBAN}"))[0] == 503 and upstream.requests == []
    assert make_proxy(fail_closed=False).request("POST", "/v1/chat/completions", _chat("merhaba"))[0] == 200 and len(upstream.requests) == 1


def test_ledger_failure_is_tolerated_only_when_fail_open(make_proxy, upstream, monkeypatch):
    proxy = make_proxy(fail_closed=False)
    monkeypatch.setattr(proxy.app.ledger, "append", lambda **_: (_ for _ in ()).throw(sqlite3.OperationalError("locked")))
    assert proxy.request("POST", "/v1/chat/completions", _chat(f"IBAN {IBAN}"))[0] == 200
    assert IBAN.encode() not in upstream.requests[0]["body"]  # redaction still applied, only the audit row was lost


# ------------------------------------------------------------------ measured latency
def test_latency_percentiles_are_measured_from_real_requests(make_proxy):
    proxy = make_proxy()
    assert json.loads(proxy.request("GET", "/api/stats")[2])["latency_ms"] == {"p50": None, "p95": None, "samples": 0}
    for _ in range(8):
        assert proxy.request("POST", "/v1/chat/completions", _chat(f"IBAN {IBAN}"))[0] == 200
    proxy.request("POST", "/v1/chat/completions", {**_chat(f"IBAN {IBAN}"), "stream": True})
    latency = json.loads(proxy.request("GET", "/api/stats")[2])["latency_ms"]
    assert latency["samples"] == 9 and 0 < latency["p50"] <= latency["p95"] < 2000
    stats = json.loads(proxy.request("GET", "/api/stats")[2])
    assert stats["mcp_calls"] == 0 and stats["idpi_blocked"] == 0 and stats["requests"] == 9
