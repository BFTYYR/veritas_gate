"""Central collector: POST /v1/ingest and GET /v1/fleet-summary, three walls in front of the fleet database.

    set VERITAS_COLLECTOR_TOKEN=<at least 16 characters>
    python -B -m veritas_gate collector-serve --host 127.0.0.1 --port 8899 --db fleet.db --token-env VERITAS_COLLECTOR_TOKEN

1. Authentication: `Authorization: Bearer <token>` and `X-Veritas-Signature: sha256=<hmac-sha256 of the raw body under the token>`, both compared in constant time.
   Wrong or missing: 401. Five failures from one address within a minute lock that address for the rest of the minute: 429.
2. Raw-PII gate (schema.validate_batch): a strict allow-list of fields; a raw TCKN, IBAN, card, e-mail or key anywhere, or any field outside the schema: 400 RAW_PII_REJECTED,
   0 rows written, nothing of the packet logged or echoed.
3. One SQLite WAL transaction per batch (store.FleetStore), so a batch is all-or-nothing and a retry is idempotent.

The server speaks plain HTTP: bind it to 127.0.0.1 behind an HTTPS reverse proxy or a VPN, never to the open internet.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import sqlite3
import ssl
import sys
import threading
import time
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from veritas_gate import __version__
from veritas_gate.collector import schema
from veritas_gate.collector.store import FleetStore

MAX_BODY = 1024 * 1024
MIN_TOKEN_CHARS = 16
SIGNATURE_HEADER = "X-Veritas-Signature"


def sign(token: str, body: bytes) -> str:
    return "sha256=" + hmac.new(token.encode("utf-8"), body, hashlib.sha256).hexdigest()


def _equal(given: str | None, expected: str) -> bool:
    return hmac.compare_digest((given or "").encode("utf-8", "surrogateescape"), expected.encode("utf-8"))


class FailureLimiter:
    """After `max_failures` bad credentials from one address inside `window` seconds that address is locked until the oldest failure expires."""

    def __init__(self, max_failures: int = 5, window: float = 60.0, clock=time.monotonic) -> None:
        self.max_failures, self.window, self.clock = max_failures, window, clock
        self._failures: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str) -> deque[float]:
        recent = self._failures.setdefault(key, deque())
        while recent and self.clock() - recent[0] > self.window:
            recent.popleft()
        return recent

    def locked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key)) >= self.max_failures

    def fail(self, key: str) -> None:
        with self._lock:
            self._recent(key).append(self.clock())


class CollectorApp:
    def __init__(self, db_path: Path | str, token: str, limiter: FailureLimiter | None = None) -> None:
        if len(token) < MIN_TOKEN_CHARS:
            raise ValueError(f"the collector token must have at least {MIN_TOKEN_CHARS} characters")
        self.token = token
        self.store = FleetStore(db_path)
        self.limiter = limiter or FailureLimiter()
        self.access_log: deque[str] = deque(maxlen=200)


def make_handler(app: CollectorApp) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"
        server_version = "VeritasCollector/" + __version__

        def log_message(self, format, *args):  # request line and status only, kept in memory: never a body, never a packet
            app.access_log.append(format % args)

        def _reply(self, status: int, payload: dict, extra: dict[str, str] | None = None) -> None:
            body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for key, value in (extra or {}).items():
                self.send_header(key, value)
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, code: str, extra: dict[str, str] | None = None) -> None:
            self._reply(status, {"error": {"type": code}}, extra)

        def _read_body(self) -> bytes | None:
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY:
                remaining = min(max(length, 0), 4 * MAX_BODY)  # drain (and drop) what was sent: answering over unread data makes Windows reset the connection
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                self._error(413 if length > MAX_BODY else 400, "BODY_SIZE")
                return None
            return self.rfile.read(length)

        def _authorised(self, body: bytes | None) -> bool:
            """Constant-time bearer check (and, for a POST, the HMAC of the body); counts a failure per address."""
            who = self.client_address[0]
            given = self.headers.get("Authorization") or ""
            bearer_ok = _equal(given[7:] if given.startswith("Bearer ") else None, app.token)
            signed_ok = True if body is None else _equal(self.headers.get(SIGNATURE_HEADER), sign(app.token, body))
            if bearer_ok and signed_ok:
                return True
            app.limiter.fail(who)
            self._error(401, "UNAUTHORIZED")
            return False

        def do_POST(self):
            body = self._read_body()  # always consumed first: answering with unread data makes Windows reset the connection
            if body is None:
                return
            if self.path.split("?", 1)[0] != "/v1/ingest":
                self._error(404, "NOT_FOUND")
                return
            if app.limiter.locked(self.client_address[0]):
                self._error(429, "RATE_LIMITED", {"Retry-After": "60"})
                return
            if not self._authorised(body):
                return
            try:
                document = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._error(400, "SCHEMA_INVALID")
                return
            try:
                rows = schema.validate_batch(document)
            except schema.Rejected as refused:
                self._error(refused.status, refused.code)
                return
            try:
                accepted, duplicates = app.store.ingest(rows)
            except sqlite3.Error:
                self._error(503, "STORE_UNAVAILABLE")
                return
            self._reply(200, {"accepted": accepted, "duplicates": duplicates})

        def do_GET(self):
            path = self.path.split("?", 1)[0]
            if path == "/v1/health":
                self._reply(200, {"status": "ok", "version": __version__})
                return
            if path != "/v1/fleet-summary":
                self._error(404, "NOT_FOUND")
                return
            if app.limiter.locked(self.client_address[0]):
                self._error(429, "RATE_LIMITED", {"Retry-After": "60"})
                return
            if not self._authorised(None):
                return
            try:
                self._reply(200, app.store.summary())
            except sqlite3.Error:
                self._error(503, "STORE_UNAVAILABLE")

    return Handler


def server_tls_context(cert: str | None, key: str | None) -> ssl.SSLContext | None:
    """None for plain HTTP. With a certificate and key: a server context that refuses anything older than TLS 1.2. ValueError (fixed text) on any problem."""
    if cert is None and key is None:
        return None
    if cert is None or key is None:
        raise ValueError("--tls-cert and --tls-key must be given together")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        context.load_cert_chain(certfile=cert, keyfile=key)
    except (ssl.SSLError, OSError, ValueError) as exc:
        raise ValueError("the TLS certificate and key could not be loaded or do not belong together") from exc
    return context


class _QuietServer(ThreadingHTTPServer):
    daemon_threads = True
    tls_context: ssl.SSLContext | None = None

    def get_request(self):
        """Accept, then wrap lazily: the handshake runs in the handler thread, so a slow or hostile TLS client can never stall the accept loop."""
        connection, address = super().get_request()
        if self.tls_context is None:
            return connection, address
        return self.tls_context.wrap_socket(connection, server_side=True, do_handshake_on_connect=False), address

    def handle_error(self, request, client_address) -> None:
        sys.stderr.write("veritas-collector: a request handler failed (details withheld)\n")


def create_collector(host: str, port: int, db_path: Path | str, token: str, limiter: FailureLimiter | None = None,
                     tls: ssl.SSLContext | None = None) -> tuple[ThreadingHTTPServer, CollectorApp]:
    app = CollectorApp(db_path, token, limiter)
    server = _QuietServer((host, port), make_handler(app))
    server.tls_context = tls
    return server, app


def serve_collector(host: str, port: int, db_path: Path | str, token_env: str, tls_cert: str | None = None, tls_key: str | None = None) -> int:
    token = os.environ.get(token_env, "")
    try:
        tls = server_tls_context(tls_cert, tls_key)
    except ValueError as exc:
        print(f"collector refused to start: {exc}", file=sys.stderr)
        return 2
    try:
        server, app = create_collector(host, port, db_path, token, tls=tls)
    except ValueError as exc:
        print(f"collector refused to start: {exc} (environment variable {token_env})", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"collector could not start: {exc.strerror or 'OS error'}", file=sys.stderr)
        return 1
    if tls is None and host not in {"127.0.0.1", "localhost", "::1"}:
        print("warning: the collector speaks plain HTTP; use --tls-cert/--tls-key, an HTTPS reverse proxy or a VPN", file=sys.stderr)
    print(f"VERITAS collector listening on {'https' if tls else 'http'}://{host}:{server.server_address[1]}  db={app.store.path}", flush=True)
    try:
        with contextlib.suppress(KeyboardInterrupt):
            server.serve_forever()
    finally:
        server.server_close()
    return 0
