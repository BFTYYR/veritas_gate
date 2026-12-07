"""Local zero-leak privacy proxy for OpenAI- and Anthropic-compatible LLM APIs (127.0.0.1 only).

Modes: AUDIT_ONLY (detect + ledger, forward untouched), REDACT_FORWARD (default: tokenize the outgoing JSON, restore
the reply, including live SSE streams), BLOCK_ON_LEAK (HTTP 403 and no upstream request on a high-risk secret).
"""
from __future__ import annotations

import http.client
import ipaddress
import json
import socket
import sqlite3
import ssl
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from veritas_gate import __version__
from veritas_gate.audit.ledger import MODES, Ledger
from veritas_gate.engine.detectors import HIGH_RISK_KINDS
from veritas_gate.engine.tokenizer import SessionVault, detokenize_json, scan_json, tokenize_json
from veritas_gate.proxy.sse import SSEDetokenizer
from veritas_gate.web import cockpit

PROVIDER_ROUTES = {"/v1/chat/completions": "openai", "/v1/responses": "openai", "/v1/messages": "anthropic"}
DEFAULT_UPSTREAMS = {"openai": "https://api.openai.com", "anthropic": "https://api.anthropic.com"}
FORWARD_HEADERS = ("authorization", "x-api-key", "anthropic-version", "anthropic-beta", "openai-organization", "openai-project", "accept", "user-agent")
TOKEN_HEADER = "X-VeritasGate-Token"
LOOPBACK_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY = 8 * 1024 * 1024
MAX_UPSTREAM_BODY = 64 * 1024 * 1024


class UpstreamRefused(ValueError):
    """The configured upstream failed the SSRF / allow-list check."""


@dataclass
class ProxyConfig:
    host: str = "127.0.0.1"
    port: int = 8787
    mode: str = "REDACT_FORWARD"
    token: str | None = None
    token_mode: str = "token"
    ledger_path: Path | None = None
    upstreams: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_UPSTREAMS))
    allowed_hosts: frozenset[str] = frozenset({"api.openai.com", "api.anthropic.com"})
    allow_loopback_upstream: bool = False  # tests only: lets an explicitly configured 127.0.0.1 mock upstream through
    upstream_timeout: float = 120.0


def _is_blocked_address(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%")[0])
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified


def check_upstream_url(url: str, config: ProxyConfig) -> tuple[str, int, bool, bool]:
    """Static checks (scheme, allow-list, no credentials in the URL): returns (host, port, use_tls, loopback_ok)."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.username or parts.password or not host:
        raise UpstreamRefused("upstream URL must be a plain host")
    loopback_ok = config.allow_loopback_upstream and host in LOOPBACK_NAMES
    if parts.scheme != "https" and not (parts.scheme == "http" and loopback_ok):
        raise UpstreamRefused("upstream must use https")
    if host not in config.allowed_hosts and not loopback_ok:
        raise UpstreamRefused(f"upstream host {host} is not on the allow-list")
    return host, parts.port or (443 if parts.scheme == "https" else 80), parts.scheme == "https", loopback_ok


def resolve_upstream(url: str, config: ProxyConfig) -> tuple[str, int, str, bool]:
    """Validate an upstream URL and pin it to a vetted IP: returns (hostname, port, pinned_ip, use_tls)."""
    host, port, use_tls, loopback_ok = check_upstream_url(url, config)
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise UpstreamRefused(f"upstream host {host} does not resolve") from exc
    addresses = [info[4][0] for info in infos]
    for address in addresses:
        if _is_blocked_address(address) and not (loopback_ok and ipaddress.ip_address(address).is_loopback):
            raise UpstreamRefused(f"upstream host {host} resolves to a private or metadata address")
    return host, port, addresses[0], use_tls


class _PinnedHTTPS(http.client.HTTPSConnection):
    """Connects to the vetted IP, verifies the certificate against the real hostname."""

    def __init__(self, host: str, port: int, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self) -> None:
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTP(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ip: str, timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ip = ip

    def connect(self) -> None:
        self.sock = socket.create_connection((self._ip, self.port), self.timeout)


class ProxyApp:
    def __init__(self, config: ProxyConfig) -> None:
        if config.mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        if config.host not in LOOPBACK_NAMES:
            raise ValueError("the proxy only binds to loopback (127.0.0.1)")
        self.config = config
        self.ledger = Ledger(config.ledger_path)
        self._mode = config.mode
        self._lock = threading.Lock()
        self.access_log: deque[str] = deque(maxlen=200)
        self.started = time.monotonic()
        for provider, url in config.upstreams.items():
            if provider not in DEFAULT_UPSTREAMS:
                raise ValueError(f"unknown provider {provider}")
            check_upstream_url(url, config)  # fail fast on a bad upstream; DNS is checked per request so offline start-up still works

    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    def set_mode(self, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        with self._lock:
            self._mode = mode

    def stats(self) -> dict:
        summary = self.ledger.summary()
        actions = summary["by_action"]
        return {
            "mode": self.mode,
            "requests": sum(n for provider, n in summary["by_provider"].items() if provider in DEFAULT_UPSTREAMS),
            "ledger_entries": summary["entries"],
            "blocked_requests": actions.get("BLOCKED", 0),
            "redacted_requests": actions.get("REDACTED", 0),
            "entities": summary["entities"],
            "entities_total": sum(summary["entities"].values()),
            "uptime_s": round(time.monotonic() - self.started, 1),
        }


def _json_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def make_handler(app: ProxyApp) -> type[BaseHTTPRequestHandler]:
    config = app.config

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"  # streams are close-delimited: no chunk framing to get wrong
        server_version = "VeritasGate/" + __version__

        def log_message(self, format, *args):  # request line + status only (never a body); real events go to the ledger
            app.access_log.append(format % args)

        # -- plumbing ------------------------------------------------------------
        def _reply(self, status: int, body: bytes, content_type: str = "application/json; charset=utf-8", extra: dict[str, str] | None = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", cockpit.CSP)
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, code: str, message: str, extra: dict | None = None) -> None:
            self._reply(status, _json_bytes({"error": {"type": code, "message": message, **(extra or {})}}))

        def _local_guard(self, api: bool) -> bool:
            """DNS-rebinding / cross-site guard plus the optional local bearer token."""
            host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
            if host not in LOOPBACK_NAMES:
                self._error(403, "bad_host", "requests must target 127.0.0.1 or localhost")
                return False
            origin = self.headers.get("Origin")
            if origin and urlsplit(origin).hostname not in LOOPBACK_NAMES:
                self._error(403, "bad_origin", "cross-site requests are not accepted")
                return False
            if api and config.token and self.headers.get(TOKEN_HEADER) != config.token:
                self._error(401, "unauthorized", f"missing or wrong {TOKEN_HEADER}")
                return False
            return True

        def _read_json(self) -> object | None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if not 0 < length <= MAX_BODY:
                self._error(400, "invalid_body", f"body must be 1..{MAX_BODY} bytes")
                return None
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._error(400, "invalid_json", "body is not valid JSON")
                return None

        # -- routes --------------------------------------------------------------
        def do_GET(self):
            path = urlsplit(self.path).path
            asset = cockpit.asset(path)
            if asset is not None:
                if self._local_guard(api=False):
                    self._reply(200, asset[1], asset[0])
                return
            if not path.startswith("/api/"):
                self._error(404, "not_found", "unknown path")
                return
            if not self._local_guard(api=True):
                return
            if path == "/api/health":
                try:
                    app.ledger.rows()
                    ledger_state = "ok"
                except (sqlite3.Error, OSError) as exc:
                    ledger_state = f"error:{type(exc).__name__}"
                self._reply(200, _json_bytes({"status": "ok" if ledger_state == "ok" else "degraded", "version": __version__, "mode": app.mode, "ledger": ledger_state}))
            elif path == "/api/stats":
                self._reply(200, _json_bytes(app.stats()))
            elif path == "/api/policy":
                self._reply(200, _json_bytes({"mode": app.mode, "modes": list(MODES), "upstream_hosts": sorted({urlsplit(u).hostname for u in config.upstreams.values()})}))
            elif path == "/api/verify-chain":
                result = app.ledger.verify_chain()
                self._reply(200, _json_bytes({"status": result.status, "entries": result.entries, "head_hash": result.head_hash,
                                              "first_bad_seq": result.first_bad_seq, "reason": result.reason}))
            else:
                self._error(404, "not_found", "unknown path")

        def do_POST(self):
            path = urlsplit(self.path).path
            if not self._local_guard(api=True):
                return
            if path in PROVIDER_ROUTES:
                self._proxy(PROVIDER_ROUTES[path], path)
            elif path == "/api/policy":
                body = self._read_json()
                if isinstance(body, dict) and body.get("mode") in MODES:
                    app.set_mode(body["mode"])
                    self._reply(200, _json_bytes({"mode": app.mode}))
                elif body is not None:
                    self._error(400, "invalid_mode", f"mode must be one of {list(MODES)}")
            elif path == "/api/test-sanitize":
                body = self._read_json()
                if isinstance(body, dict) and isinstance(body.get("text"), str):
                    vault = SessionVault(config.token_mode)
                    sanitized, counts = tokenize_json(body["text"], vault)
                    app.ledger.append(session_id=vault.session_id, provider="sandbox", mode=app.mode, counts=counts, action="REDACTED" if counts else "ALLOWED")
                    self._reply(200, _json_bytes({"sanitized": sanitized, "restored": detokenize_json(sanitized, vault), "counts": counts,
                                                  "high_risk": any(k in HIGH_RISK_KINDS for k in counts)}))
                elif body is not None:
                    self._error(400, "invalid_body", 'expected {"text": "..."}')
            else:
                self._error(404, "not_found", "unknown path")

        # -- the proxy itself ----------------------------------------------------
        def _proxy(self, provider: str, path: str) -> None:
            body = self._read_json()
            if body is None:
                return
            mode, vault = app.mode, SessionVault(config.token_mode)
            if mode == "REDACT_FORWARD":
                outgoing, counts = tokenize_json(body, vault)
                action = "REDACTED" if counts else "ALLOWED"
            else:  # AUDIT_ONLY / BLOCK_ON_LEAK: look first, change nothing unless a low-risk redaction is still due
                outgoing, counts = body, scan_json(body)
                action = "AUDITED" if counts else "ALLOWED"
                if mode == "BLOCK_ON_LEAK" and any(kind in HIGH_RISK_KINDS for kind in counts):
                    app.ledger.append(session_id=vault.session_id, provider=provider, mode=mode, counts=counts, action="BLOCKED")
                    self._error(403, "veritas_gate_blocked", "a high-risk secret or identifier was found; nothing left this machine", {"entities": counts})
                    return
                if mode == "BLOCK_ON_LEAK":  # low-risk identifiers (e-mail, phone) are still redacted on the way out
                    outgoing, counts = tokenize_json(body, vault)
                    action = "REDACTED" if counts else "ALLOWED"
            try:
                host, port, ip, tls = resolve_upstream(config.upstreams[provider], config)
            except UpstreamRefused as exc:
                app.ledger.append(session_id=vault.session_id, provider=provider, mode=mode, counts=counts, action="UPSTREAM_ERROR")
                self._error(502, "upstream_refused", str(exc))
                return
            headers = {k: v for k, v in ((name, self.headers.get(name)) for name in FORWARD_HEADERS) if v}
            headers["Content-Type"] = "application/json"
            payload = _json_bytes(outgoing)
            connection = (_PinnedHTTPS if tls else _PinnedHTTP)(host, port, ip, config.upstream_timeout)
            try:
                connection.request("POST", path, body=payload, headers=headers)
                upstream = connection.getresponse()
            except (OSError, http.client.HTTPException):
                connection.close()
                app.ledger.append(session_id=vault.session_id, provider=provider, mode=mode, counts=counts, action="UPSTREAM_ERROR")
                self._error(502, "upstream_unreachable", "the upstream LLM API could not be reached")
                return
            app.ledger.append(session_id=vault.session_id, provider=provider, mode=mode, counts=counts, action=action)
            try:
                content_type = upstream.getheader("Content-Type") or "application/octet-stream"
                if content_type.startswith("text/event-stream"):
                    self._stream(upstream, content_type, vault, len(vault) > 0)
                else:
                    raw = upstream.read(MAX_UPSTREAM_BODY)
                    if len(vault) > 0 and "json" in content_type:
                        try:
                            raw = _json_bytes(detokenize_json(json.loads(raw.decode("utf-8")), vault))
                        except (UnicodeDecodeError, ValueError):
                            pass  # not JSON after all: forward the bytes untouched
                    self._reply(upstream.status, raw, content_type)
            finally:
                connection.close()

        def _stream(self, upstream: http.client.HTTPResponse, content_type: str, vault: SessionVault, restore: bool) -> None:
            self.send_response(upstream.status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            detok = SSEDetokenizer(vault) if restore else None
            try:
                while True:
                    chunk = upstream.read1(4096) if hasattr(upstream, "read1") else upstream.read(4096)
                    if not chunk:
                        break
                    for piece in (detok.feed(chunk) if detok else [chunk]):
                        self.wfile.write(piece)
                        self.wfile.flush()
                if detok:
                    for piece in detok.finish():
                        self.wfile.write(piece)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return  # client went away; nothing more to restore

    return Handler


def create_server(config: ProxyConfig) -> tuple[ThreadingHTTPServer, ProxyApp]:
    app = ProxyApp(config)
    server = ThreadingHTTPServer((config.host, config.port), make_handler(app))
    server.daemon_threads = True
    return server, app


def serve(config: ProxyConfig) -> None:
    server, app = create_server(config)
    print(f"VERITAS-GATE listening on http://{config.host}:{server.server_address[1]}  mode={app.mode}  ledger={app.ledger.path}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
