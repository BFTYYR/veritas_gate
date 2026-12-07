"""Real proxy, real mock upstream, real sockets: the upstream must never see a secret, the client must get every value back."""
from __future__ import annotations

import http.client
import json

import pytest

from tests.conftest import PROMPT, SECRETS
from veritas_gate.proxy.llm_proxy import ProxyApp, ProxyConfig, UpstreamRefused, resolve_upstream

# assembled at runtime so no source file holds a token-shaped literal
USER_CRED = "sk" + "-user-upstream-credential-0123456789"
BODIES = {
    "/v1/chat/completions": lambda stream: {"model": "m", "stream": stream, "messages": [{"role": "user", "content": PROMPT}]},
    "/v1/messages": lambda stream: {"model": "m", "stream": stream, "max_tokens": 64, "messages": [{"role": "user", "content": [{"type": "text", "text": PROMPT}]}]},
    "/v1/responses": lambda stream: {"model": "m", "stream": stream, "input": PROMPT},
}
ECHO = "Echo: " + PROMPT


def _reply_text(path: str, data: dict) -> str:
    if path == "/v1/chat/completions":
        return data["choices"][0]["message"]["content"]
    if path == "/v1/messages":
        return data["content"][0]["text"]
    return data["output"][0]["content"][0]["text"]


def _sse_events(raw: bytes) -> list[tuple[str, str]]:
    events = []
    for block in raw.decode("utf-8").replace("\r\n", "\n").split("\n\n"):
        name, data = "", []
        for line in block.split("\n"):
            if line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                data.append(line[5:].lstrip())
        if data:
            events.append((name, "\n".join(data)))
    return events


def _stream_text(events: list[tuple[str, str]]) -> str:
    parts = []
    for _, data in events:
        if data == "[DONE]":
            continue
        obj = json.loads(data)
        for choice in obj.get("choices") or []:
            parts.append(choice.get("delta", {}).get("content") or "")
        delta = obj.get("delta")
        if isinstance(delta, dict):
            parts.append(delta.get("text") or "")
        elif isinstance(delta, str):
            parts.append(delta)
    return "".join(parts)


def _assert_no_secret(raw: bytes) -> None:
    text = raw.decode("utf-8", "replace")
    for name, value in SECRETS.items():
        assert value not in text, f"{name} reached the upstream"
    assert "Ab3dE5gH7j" not in text and "532 123 45 67" not in text


# ------------------------------------------------------------------ REDACT_FORWARD (default): JSON
@pytest.mark.parametrize("path", list(BODIES))
def test_json_round_trip_upstream_sees_zero_secret_bytes_client_gets_everything_back(make_proxy, upstream, path):
    proxy = make_proxy()
    status, headers, raw = proxy.request("POST", path, BODIES[path](False), {"Authorization": "Bearer " + USER_CRED})
    assert status == 200 and "set-cookie" not in headers
    assert _reply_text(path, json.loads(raw)) == ECHO
    (seen,) = upstream.requests
    _assert_no_secret(seen["body"])
    assert b"\xc2\xabVG:IBAN:01\xc2\xbb" in seen["body"] and b"\xc2\xabVG:APIKEY:01\xc2\xbb" in seen["body"]
    assert seen["auth"] == "Bearer " + USER_CRED  # the caller's own credential still reaches its provider
    assert b"07.12.2026" in seen["body"] and b"12.500 TL" in seen["body"]  # false-positive shield holds on the wire


# ------------------------------------------------------------------ REDACT_FORWARD: live SSE with tokens split mid-event
@pytest.mark.parametrize("path", list(BODIES))
def test_sse_stream_is_restored_live_with_no_half_token_in_any_event(make_proxy, upstream, path):
    proxy = make_proxy()
    status, headers, raw = proxy.request("POST", path, BODIES[path](True))
    assert status == 200 and headers["content-type"].startswith("text/event-stream")
    _assert_no_secret(upstream.requests[0]["body"])
    events = _sse_events(raw)
    assert len(events) > 20
    for _, data in events:
        assert "«" not in data and "VG:" not in data, f"half token leaked in event: {data[:80]}"
    assert _stream_text(events) == ECHO
    for value in (SECRETS["iban"], SECRETS["apikey"], SECRETS["phone"]):
        assert value in _stream_text(events)


def test_stream_terminal_events_still_arrive_after_flush(make_proxy):
    proxy = make_proxy()
    _, _, raw = proxy.request("POST", "/v1/chat/completions", BODIES["/v1/chat/completions"](True))
    events = _sse_events(raw)
    assert events[-1][1] == "[DONE]" and json.loads(events[-2][1])["choices"][0]["finish_reason"] == "stop"
    _, _, raw = proxy.request("POST", "/v1/messages", BODIES["/v1/messages"](True))
    assert [name for name, _ in _sse_events(raw)][-2:] == ["content_block_stop", "message_stop"]


# ------------------------------------------------------------------ BLOCK_ON_LEAK / AUDIT_ONLY
def test_block_on_leak_returns_403_and_sends_zero_requests_upstream(make_proxy, upstream):
    proxy = make_proxy(mode="BLOCK_ON_LEAK")
    status, _, raw = proxy.request("POST", "/v1/chat/completions", BODIES["/v1/chat/completions"](False))
    assert status == 403 and json.loads(raw)["error"]["type"] == "veritas_gate_blocked"
    assert upstream.requests == []
    assert proxy.app.ledger.rows()[-1]["action"] == "BLOCKED"
    assert proxy.app.stats()["blocked_requests"] == 1


def test_block_on_leak_still_redacts_low_risk_values_and_forwards(make_proxy, upstream):
    proxy = make_proxy(mode="BLOCK_ON_LEAK")
    body = {"model": "m", "messages": [{"role": "user", "content": "yaz: ayse.yilmaz@sirket-ornek.com ve +90 532 123 45 67"}]}
    status, _, raw = proxy.request("POST", "/v1/chat/completions", body)
    assert status == 200 and len(upstream.requests) == 1
    assert b"ayse.yilmaz" not in upstream.requests[0]["body"] and b"532 123" not in upstream.requests[0]["body"]
    assert "ayse.yilmaz@sirket-ornek.com" in _reply_text("/v1/chat/completions", json.loads(raw))


def test_audit_only_records_but_changes_nothing(make_proxy, upstream):
    proxy = make_proxy(mode="AUDIT_ONLY")
    status, _, raw = proxy.request("POST", "/v1/chat/completions", BODIES["/v1/chat/completions"](False))
    assert status == 200 and _reply_text("/v1/chat/completions", json.loads(raw)) == ECHO
    assert SECRETS["iban"].encode() in upstream.requests[0]["body"]  # untouched on purpose
    last = proxy.app.ledger.rows()[-1]
    assert last["action"] == "AUDITED" and json.loads(last["entity_counts_json"])["IBAN"] == 1


def test_mode_can_be_switched_live_through_the_policy_api(make_proxy, upstream):
    proxy = make_proxy(mode="AUDIT_ONLY")
    assert proxy.request("GET", "/api/policy")[2] and json.loads(proxy.request("GET", "/api/policy")[2])["mode"] == "AUDIT_ONLY"
    assert proxy.request("POST", "/api/policy", {"mode": "BLOCK_ON_LEAK"})[0] == 200
    assert proxy.request("POST", "/v1/chat/completions", BODIES["/v1/chat/completions"](False))[0] == 403
    assert proxy.request("POST", "/api/policy", {"mode": "NOPE"})[0] == 400
    assert upstream.requests == []


# ------------------------------------------------------------------ local API
def test_health_stats_verify_chain_and_test_sanitize(make_proxy):
    proxy = make_proxy()
    assert json.loads(proxy.request("GET", "/api/health")[2]) == {"status": "ok", "version": "0.1.0", "mode": "REDACT_FORWARD", "ledger": "ok"}
    status, _, raw = proxy.request("POST", "/api/test-sanitize", {"text": f"IBAN {SECRETS['iban']} tarih 07.12.2026"})
    result = json.loads(raw)
    assert status == 200 and SECRETS["iban"] not in result["sanitized"] and "07.12.2026" in result["sanitized"]
    assert result["restored"] == f"IBAN {SECRETS['iban']} tarih 07.12.2026" and result["counts"] == {"IBAN": 1} and result["high_risk"] is True
    stats = json.loads(proxy.request("GET", "/api/stats")[2])
    assert stats["entities_total"] == 1 and stats["ledger_entries"] == 1 and stats["requests"] == 0
    chain = json.loads(proxy.request("GET", "/api/verify-chain")[2])
    assert chain["status"] == "OK" and chain["entries"] == 1
    assert proxy.request("POST", "/api/test-sanitize", {"nope": 1})[0] == 400
    assert proxy.request("GET", "/api/nope")[0] == 404


def test_cockpit_assets_are_served_with_a_strict_csp_and_no_external_resource(make_proxy):
    proxy = make_proxy()
    status, headers, raw = proxy.request("GET", "/")
    assert status == 200 and headers["content-type"].startswith("text/html")
    assert "script-src 'self'" in headers["content-security-policy"] and "default-src 'self'" in headers["content-security-policy"]
    assert b"http://" not in raw and b"https://" not in raw
    assert proxy.request("GET", "/cockpit.js")[0] == 200 and proxy.request("GET", "/cockpit.css")[0] == 200


# ------------------------------------------------------------------ guards
def test_requests_for_a_foreign_host_or_origin_are_refused(make_proxy):
    proxy = make_proxy()
    assert proxy.request("GET", "/api/health", headers={"Host": "evil.example.com"})[0] == 403  # DNS rebinding
    assert proxy.request("POST", "/api/policy", {"mode": "AUDIT_ONLY"}, {"Origin": "https://evil.example.com"})[0] == 403  # CSRF from a web page
    assert proxy.request("GET", "/api/health", headers={"Origin": f"http://127.0.0.1:{proxy.port}"})[0] == 200


def test_local_bearer_token_is_enforced_when_configured(make_proxy, upstream):
    proxy = make_proxy(token="s3cret-local-token")
    assert proxy.request("GET", "/api/health")[0] == 401
    assert proxy.request("POST", "/v1/chat/completions", BODIES["/v1/chat/completions"](False))[0] == 401
    assert upstream.requests == []
    assert proxy.request("GET", "/api/health", headers={"X-VeritasGate-Token": "s3cret-local-token"})[0] == 200
    assert proxy.request("GET", "/")[0] == 200  # static cockpit shell loads, its API calls need the token


def test_rejected_posts_with_large_bodies_always_get_their_status_back(make_proxy, upstream):
    """Regression: answering 401/403 without reading the body made Windows reset the connection (WinError 10053) now and then."""
    proxy = make_proxy(token="local-token-for-this-test")
    big = {"model": "m", "messages": [{"role": "user", "content": "x" * 300_000}]}
    assert [proxy.request("POST", "/v1/chat/completions", big)[0] for _ in range(25)] == [401] * 25
    assert [proxy.request("POST", "/v1/chat/completions", big, {"Host": "evil.example.com"})[0] for _ in range(10)] == [403] * 10
    assert [proxy.request("POST", "/v1/unknown", big, {"X-VeritasGate-Token": "local-token-for-this-test"})[0] for _ in range(10)] == [404] * 10
    assert upstream.requests == []


def test_bad_bodies_are_rejected_cleanly(make_proxy):
    proxy = make_proxy()
    connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    connection.request("POST", "/v1/chat/completions", body=b"{not json", headers={"Content-Type": "application/json"})
    assert connection.getresponse().status == 400
    connection.close()
    connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    connection.request("POST", "/v1/chat/completions", body=b"", headers={"Content-Length": "0"})
    assert connection.getresponse().status == 400
    connection.close()
    assert proxy.request("POST", "/v1/unknown", {"a": 1})[0] == 404


def test_unreachable_upstream_gives_502_and_a_ledger_entry(make_proxy, upstream):
    proxy = make_proxy()
    upstream.close()
    status, _, raw = proxy.request("POST", "/v1/chat/completions", BODIES["/v1/chat/completions"](False))
    assert status == 502 and json.loads(raw)["error"]["type"] == "upstream_unreachable"
    assert proxy.app.ledger.rows()[-1]["action"] == "UPSTREAM_ERROR"
    assert SECRETS["iban"] not in raw.decode()


# ------------------------------------------------------------------ binding + SSRF
def test_proxy_binds_loopback_only(make_proxy):
    proxy = make_proxy()
    assert proxy.server.server_address[0] == "127.0.0.1"
    for host in ("0.0.0.0", "192.168.1.5", "::"):
        with pytest.raises(ValueError):
            ProxyApp(ProxyConfig(host=host))


@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/",
    "https://169.254.169.254/",
    "https://10.0.0.5/",
    "https://127.0.0.1:8080/",
    "https://localhost/",
    "http://api.openai.com/",
    "https://evil.example.com/",
    "https://user:pass@api.openai.com/",
    "ftp://api.openai.com/",
    "https:///nohost",
])
def test_ssrf_guard_refuses_private_metadata_plain_http_and_unlisted_hosts(url):
    with pytest.raises(UpstreamRefused) as refused:
        resolve_upstream(url, ProxyConfig())
    assert str(refused.value)


def test_loopback_mock_is_allowed_only_when_the_test_flag_is_set(upstream):
    with pytest.raises(UpstreamRefused):
        resolve_upstream(upstream.url, ProxyConfig())
    host, port, ip, tls = resolve_upstream(upstream.url, ProxyConfig(allow_loopback_upstream=True))
    assert (host, ip, tls) == ("127.0.0.1", "127.0.0.1", False) and port == int(upstream.url.rsplit(":", 1)[1])
    with pytest.raises(UpstreamRefused):  # the flag never opens the cloud-metadata address
        resolve_upstream("http://169.254.169.254/", ProxyConfig(allow_loopback_upstream=True))
    with pytest.raises(UpstreamRefused):
        ProxyApp(ProxyConfig(upstreams={"openai": "https://evil.example.com"}))


def test_ledger_after_traffic_is_valid_and_holds_no_raw_value(make_proxy, tmp_path):
    path = tmp_path / "traffic.db"
    proxy = make_proxy(ledger_path=path)
    for route, build in BODIES.items():
        proxy.request("POST", route, build(False))
        proxy.request("POST", route, build(True))
    assert proxy.app.ledger.verify_chain().ok and proxy.app.ledger.verify_chain().entries == 6
    blob = b"".join(p.read_bytes() for p in tmp_path.glob("traffic.db*"))
    _assert_no_secret(blob)
