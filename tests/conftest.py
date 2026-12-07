"""Shared fixtures: a real mock LLM upstream on 127.0.0.1 and a real running proxy in front of it. Nothing leaves the machine."""
from __future__ import annotations

import http.client
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from veritas_gate.proxy.llm_proxy import ProxyConfig, create_server

# Real-shaped values that pass every checksum; the e2e tests prove none of them reach the upstream.
SECRETS = {
    "iban": "TR330006100519786457841326",
    "tckn": "10000000146",
    "card": "4111 1111 1111 1111",
    "phone": "+90 532 123 45 67",
    "email": "ayse.yilmaz@sirket-ornek.com",
    "apikey": "sk-" "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f",
}
PROMPT = (
    "Merhaba, IBAN'ım {iban}, TCKN {tckn}, kartım {card}, telefonum {phone}, e-posta {email}. "
    "Anahtar: {apikey}. Toplantı 07.12.2026, tutar 12.500 TL, sürüm 1.1.2."
).format(**SECRETS)


def _texts(value) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [t for item in value for t in _texts(item)]
    if isinstance(value, dict):
        return [t for key, item in value.items() if key in ("content", "text", "messages", "input", "system") for t in _texts(item)]
    return []


class MockUpstream:
    """Echoes what it receives. Streams in 5-character slices and splits events mid-write to torture the detokenizer."""

    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.access_log: list[str] = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.0"

            def log_message(self, format, *args):
                outer.access_log.append(format % args)

            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.requests.append({"path": self.path, "body": raw, "auth": self.headers.get("Authorization") or self.headers.get("x-api-key")})
                body = json.loads(raw.decode("utf-8"))
                echo = "Echo: " + " | ".join(_texts(body))
                provider = "anthropic" if self.path == "/v1/messages" else ("responses" if self.path == "/v1/responses" else "openai")
                if body.get("stream") is True:
                    self._stream(provider, echo)
                else:
                    self._json(provider, echo)

            def _json(self, provider: str, echo: str) -> None:
                payload = {
                    "openai": {"choices": [{"index": 0, "message": {"role": "assistant", "content": echo}, "finish_reason": "stop"}]},
                    "responses": {"output": [{"content": [{"type": "output_text", "text": echo}]}]},
                    "anthropic": {"role": "assistant", "content": [{"type": "text", "text": echo}]},
                }[provider]
                data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _emit(self, event: str | None, obj) -> None:
                data = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
                frame = (f"event: {event}\n" if event else "") + f"data: {data}\n\n"
                raw = frame.encode("utf-8")
                middle = len(raw) // 2
                self.wfile.write(raw[:middle])
                self.wfile.flush()
                time.sleep(0.002)
                self.wfile.write(raw[middle:])
                self.wfile.flush()

            def _stream(self, provider: str, echo: str) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                pieces = [echo[i:i + 5] for i in range(0, len(echo), 5)]
                if provider == "openai":
                    self._emit(None, {"choices": [{"index": 0, "delta": {"role": "assistant"}}]})
                    for piece in pieces:
                        self._emit(None, {"choices": [{"index": 0, "delta": {"content": piece}}]})
                    self._emit(None, {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]})
                    self._emit(None, "[DONE]")
                elif provider == "anthropic":
                    self._emit("message_start", {"type": "message_start", "message": {"role": "assistant"}})
                    self._emit("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
                    for piece in pieces:
                        self._emit("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": piece}})
                        self._emit("ping", {"type": "ping"})
                    self._emit("content_block_stop", {"type": "content_block_stop", "index": 0})
                    self._emit("message_stop", {"type": "message_stop"})
                else:
                    for piece in pieces:
                        self._emit("response.output_text.delta", {"type": "response.output_text.delta", "item_id": "i1", "output_index": 0, "content_index": 0, "delta": piece})
                    self._emit("response.completed", {"type": "response.completed"})

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class RunningProxy:
    def __init__(self, upstream: MockUpstream, ledger_path, **overrides) -> None:
        settings = {"port": 0, "ledger_path": ledger_path, "upstreams": {"openai": upstream.url, "anthropic": upstream.url},
                    "allow_loopback_upstream": True, "upstream_timeout": 10.0}
        settings.update(overrides)
        self.config = ProxyConfig(**settings)
        self.server, self.app = create_server(self.config)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def request(self, method: str, path: str, payload=None, headers: dict | None = None) -> tuple[int, dict, bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=20)
        body = None if payload is None else json.dumps(payload).encode("utf-8")
        merged = {"Content-Type": "application/json", **(headers or {})}
        connection.request(method, path, body=body, headers=merged)
        response = connection.getresponse()
        data = response.read()
        result = (response.status, {k.lower(): v for k, v in response.getheaders()}, data)
        connection.close()
        return result

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def upstream():
    mock = MockUpstream()
    yield mock
    mock.close()


@pytest.fixture
def make_proxy(upstream, tmp_path):
    started: list[RunningProxy] = []

    def factory(**overrides) -> RunningProxy:
        proxy = RunningProxy(upstream, overrides.pop("ledger_path", tmp_path / f"ledger{len(started)}.db"), **overrides)
        started.append(proxy)
        return proxy

    yield factory
    for proxy in started:
        proxy.close()
