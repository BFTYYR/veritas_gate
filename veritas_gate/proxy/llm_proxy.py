"""Local zero-leak privacy proxy for OpenAI- and Anthropic-compatible LLM APIs (127.0.0.1 only).

Modes: AUDIT_ONLY (detect + ledger, forward untouched), REDACT_FORWARD (default: tokenize the outgoing JSON, restore
the reply, including live SSE streams), BLOCK_ON_LEAK (HTTP 403 and no upstream request on a high-risk secret).
"""
from __future__ import annotations

import base64
import binascii
import contextlib
import hmac
import http.client
import ipaddress
import json
import os
import secrets
import socket
import sqlite3
import ssl
import sys
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from veritas_gate import __version__, snippets
from veritas_gate.airlock import file_airlock
from veritas_gate.airlock.clipboard_watchdog import WATCH_MODES, ClipboardPort, ClipboardWatchdog, WindowsClipboardPort
from veritas_gate.audit import aegis_sig, compliance_report, shadow_report, siem_export, siem_exporter, support_bundle
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.audit.compliance_report import percentile
from veritas_gate.audit.ledger import MODES, Ledger
from veritas_gate.engine import exfil_guard
from veritas_gate.engine.detectors import LLM_RISK_KINDS
from veritas_gate.engine.tokenizer import SessionVault, detokenize_json, scan_json, tokenize_json
from veritas_gate.policy.budget_guard import QuotaTracker, provider_host_allowed
from veritas_gate.policy.profiles import PROFILE_NAMES, get_profile
from veritas_gate.policy.rules import PolicyRules
from veritas_gate.proxy.sse import SSEDetokenizer
from veritas_gate.web import cockpit

PROVIDER_ROUTES = {"/v1/chat/completions": "openai", "/v1/responses": "openai", "/v1/messages": "anthropic"}
COCKPIT_MODES = {"audit-only": "AUDIT_ONLY", "enforce": "BLOCK_ON_LEAK"}
COCKPIT_REDACTION = {"mask": "token", "fpe": "fpe"}
DEFAULT_UPSTREAMS = {"openai": "https://api.openai.com", "anthropic": "https://api.anthropic.com"}
FORWARD_HEADERS = ("authorization", "x-api-key", "anthropic-version", "anthropic-beta", "openai-organization", "openai-project", "accept", "user-agent")
TOKEN_HEADER = "X-VeritasGate-Token"
AGENT_HEADER = "X-Veritas-Agent"
LOOPBACK_NAMES = frozenset({"127.0.0.1", "localhost", "::1"})
MAX_BODY = 8 * 1024 * 1024
MAX_UPSTREAM_BODY = 64 * 1024 * 1024
FILE_BODY_MAX = 7 * 1024 * 1024  # veri-kaynagi: 5 MB dosyanin base64 hali (~6.7 MB) + JSON zarfi
MAX_FILE_SESSIONS = 32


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
    fail_closed: bool = True  # a screening or ledger failure stops the request (503) instead of letting it through
    policy: PolicyRules | None = None
    audit_sink: AuditSink | None = None  # passive audit: in AUDIT_ONLY every request body is queued here (counts + fingerprints, never a raw value)
    profile: str = "default"  # policy profile name (veritas_gate.policy.profiles); unknown names are rejected by the CLI before this is built
    aegis_lock: Path | None = None  # read-only supply-chain lock to verify; None: NOT_CONFIGURED
    aegis_sig: Path | None = None  # detached aegis.lock.sig/1 for the lock; with aegis_pub_key a valid signature gives VERIFIED_SIGNED
    aegis_pub_key: Path | None = None  # PUBLIC KEY PEM that must have signed the lock
    audit_db_path: Path | None = None  # where the cockpit may start the audit sink when it switches to audit-only
    collector: Any = None  # opt-in fleet sender (collector.client.CollectorClient); None: no network at all
    config_path: Path | None = None  # config.json the cockpit writes (mode, profile, redaction_mode) atomically; None: not saved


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


def screen_body(body: Any, mode: str, vault: SessionVault, rules: PolicyRules | None, *, kinds: frozenset[str] | None = None, stop_kinds: frozenset[str] = LLM_RISK_KINDS) -> tuple[Any, dict[str, int], str, bool]:
    """Apply the policy mode to a request body: (outgoing body, entity counts, ledger action, blocked?)."""
    if mode == "REDACT_FORWARD":
        outgoing, counts = tokenize_json(body, vault, rules=rules, enterprise_kinds=True, kinds=kinds)
        return outgoing, counts, "REDACTED" if counts else "ALLOWED", False
    counts = scan_json(body, rules=rules, enterprise_kinds=True, kinds=kinds)
    if mode == "BLOCK_ON_LEAK":
        if any(kind in stop_kinds for kind in counts):
            return body, counts, "BLOCKED", True
        outgoing, counts = tokenize_json(body, vault, rules=rules, enterprise_kinds=True, kinds=kinds)  # low-risk identifiers (e-mail, phone) are still redacted on the way out
        return outgoing, counts, "REDACTED" if counts else "ALLOWED", False
    return body, counts, "AUDITED" if counts else "ALLOWED", False  # AUDIT_ONLY: look, record, change nothing


class LatencyTracker:
    """Rolling window of the time the gate itself adds to a request (screening + restoring), in milliseconds."""

    def __init__(self, size: int = 2000) -> None:
        self._values: deque[float] = deque(maxlen=size)
        self._lock = threading.Lock()

    def add(self, milliseconds: float) -> None:
        with self._lock:
            self._values.append(milliseconds)

    def snapshot(self) -> dict:
        with self._lock:
            values = list(self._values)
        return {"p50": percentile(values, 50), "p95": percentile(values, 95), "samples": len(values)}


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
        self.latency = LatencyTracker()
        self._audit_cache: tuple[int, dict] | None = None
        self._vaults: OrderedDict[str, SessionVault] = OrderedDict()
        self.quotas = QuotaTracker()
        self.started = time.monotonic()
        self.watch_port_factory: Callable[[], ClipboardPort] = WindowsClipboardPort  # tests inject an in-memory clipboard
        self.watch_vault_dir: Path | None = None
        self.watchdog: ClipboardWatchdog | None = None
        for provider, url in config.upstreams.items():
            if provider not in DEFAULT_UPSTREAMS:
                raise ValueError(f"unknown provider {provider}")
            check_upstream_url(url, config)  # fail fast on a bad upstream; DNS is checked per request so offline start-up still works

    def remember_vault(self, vault: SessionVault) -> None:
        """Keep the newest vaults in memory so a masked file can be restored in the same run; nothing is written to disk."""
        with self._lock:
            self._vaults[vault.session_id] = vault
            self._vaults.move_to_end(vault.session_id)
            while len(self._vaults) > MAX_FILE_SESSIONS:
                self._vaults.popitem(last=False)

    def vault_for(self, session_id: str) -> SessionVault | None:
        with self._lock:
            return self._vaults.get(session_id)

    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    def set_mode(self, mode: str) -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        with self._lock:
            self._mode = mode

    @property
    def profile(self):
        return get_profile(self.config.profile)

    def apply_config(self, mode: str, profile: str, redaction_mode: str) -> dict:
        """Validate, switch the running proxy at once, then save config.json atomically. ValueError (nothing changed) on any bad choice."""
        if mode not in COCKPIT_MODES or profile not in PROFILE_NAMES or redaction_mode not in COCKPIT_REDACTION:
            raise ValueError("mode, profile or redaction_mode is not an allowed choice")
        wanted, chosen = COCKPIT_MODES[mode], get_profile(profile)
        sink = self.config.audit_sink
        if wanted == "AUDIT_ONLY" and (sink is None or profile != self.config.profile):
            if self.config.audit_db_path is None and sink is None:
                raise ValueError("no audit database is configured for audit-only")
            target = sink.path if sink is not None else self.config.audit_db_path
            if sink is not None:
                sink.close()
            sink = AuditSink(target, self.config.policy, enterprise_kinds=True, kinds=chosen.kinds)
        with self._lock:
            self._mode = wanted
            self.config.profile = profile
            self.config.token_mode = COCKPIT_REDACTION[redaction_mode]
            self.config.audit_sink = sink
        return {"mode": mode, "profile": profile, "redaction_mode": redaction_mode, "saved": self._save_config(mode, profile, redaction_mode)}

    def _save_config(self, mode: str, profile: str, redaction_mode: str) -> bool:
        path = self.config.config_path
        if path is None:
            return False
        try:
            stored = json.loads(path.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            stored = {}
        stored = stored if isinstance(stored, dict) else {}
        stored.update({"mode": mode, "profile": profile, "redaction_mode": redaction_mode})
        scratch = path.with_name(path.name + ".tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            scratch.write_text(json.dumps(stored, indent=2) + "\n", encoding="utf-8")
            os.replace(scratch, path)
        except OSError:
            return False
        return True

    def lock_status(self) -> dict:
        return aegis_sig.inspect_signed(self.config.aegis_lock, self.config.aegis_sig, self.config.aegis_pub_key)

    def audit_db(self) -> Path | None:
        sink = self.config.audit_sink
        if sink is not None:
            sink.flush()
            return sink.path
        return self.config.audit_db_path if self.config.audit_db_path and self.config.audit_db_path.is_file() else None

    def support_zip(self) -> bytes:
        chain = self.ledger.verify_chain()
        doctor = support_bundle.cockpit_doctor(chain.status, chain.ok, chain.entries)
        files = support_bundle.build_files(doctor, support_bundle.installed_license_summary(), self.audit_db(), self.config.config_path)
        return support_bundle.bundle_bytes(files)

    def watch_status(self) -> dict:
        if self.watchdog is None:
            return {"enabled": False, "mode": "AUTO_MASK", "events_total": 0, "events_kept": 0, "recent": [], "session_id": None, "last_error": None}
        return self.watchdog.status()

    def watch_toggle(self, mode: str, enabled: bool) -> dict:
        """Start, retune or stop the clipboard watchdog. Raises ValueError for an unknown mode, OSError when no clipboard is available."""
        if mode not in WATCH_MODES:
            raise ValueError(f"mode must be one of {list(WATCH_MODES)}")
        with self._lock:
            if enabled and self.watchdog is None:
                self.watchdog = ClipboardWatchdog(self.watch_port_factory(), mode=mode, ledger=self.ledger, vault_dir=self.watch_vault_dir)
            watchdog = self.watchdog
        if watchdog is not None:
            watchdog.set_mode(mode)
            if enabled:
                watchdog.start()
            else:
                watchdog.stop()
        return self.watch_status()

    def _audit_totals(self, entries: int) -> dict:
        with self._lock:
            cached = self._audit_cache
        if cached is not None and cached[0] == entries:
            return cached[1]
        totals = compliance_report.aggregate(self.ledger.rows())["totals"]
        with self._lock:
            self._audit_cache = (entries, totals)
        return totals

    def stats(self) -> dict:
        summary = self.ledger.summary()
        actions = summary["by_action"]
        audit = self._audit_totals(summary["entries"])
        return {
            "mode": self.mode,
            "requests": sum(n for provider, n in summary["by_provider"].items() if provider in DEFAULT_UPSTREAMS),
            "ledger_entries": summary["entries"],
            "blocked_requests": actions.get("BLOCKED", 0),
            "redacted_requests": actions.get("REDACTED", 0),
            "entities": summary["entities"],
            "entities_total": sum(n for kind, n in summary["entities"].items() if kind != "IDPI"),
            "mcp_calls": audit["mcp_calls"],
            "mcp_blocked": audit["mcp_blocked"],
            "idpi_detected": audit["idpi_detected"],
            "idpi_blocked": audit["idpi_blocked"],
            "tool_poisoning": audit["tool_poisoning"],
            "rug_pulls": audit["rug_pulls"],
            "exfil_beacons": audit["exfil_beacons"],
            "latency_ms": self.latency.snapshot(),
            "fail_closed": self.config.fail_closed,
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

        def _discard_body(self) -> None:
            """Read (and drop) unread bytes with a short timeout: prevents Windows WinError 10053 on real uploads and blocks slowloris hangs."""
            if getattr(self, "_body_read", False):
                return
            self._body_read = True
            try:
                raw_len = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return
            if raw_len <= 0:
                return
            remaining = min(raw_len, 2 * MAX_BODY)
            old_timeout = None
            try:
                old_timeout = self.connection.gettimeout()
                self.connection.settimeout(0.25)
                while remaining > 0:
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except OSError:
                return
            finally:
                with contextlib.suppress(OSError):
                    self.connection.settimeout(old_timeout)

        def _error(self, status: int, code: str, message: str, extra: dict | None = None) -> None:
            if self.command == "POST":
                self._discard_body()
            self._reply(status, _json_bytes({"error": {"type": code, "message": message, **(extra or {})}}))

        def _local_guard(self, api: bool) -> bool:
            """DNS-rebinding / cross-site guard plus the optional local bearer token."""
            if not _host_is_loopback(self.headers.get("Host")):
                self._error(403, "bad_host", "requests must target 127.0.0.1 or localhost")
                return False
            if not _origin_is_allowed(self.headers.get("Origin")):
                self._error(403, "bad_origin", "cross-site requests are not accepted")
                return False
            if (self.headers.get("Sec-Fetch-Site") or "").strip().lower() == "cross-site":
                self._error(403, "bad_origin", "cross-site requests are not accepted")
                return False
            if api and config.token and not _token_ok(self.headers.get(TOKEN_HEADER), config.token):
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
            self._body_read = True
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                self._error(400, "invalid_json", "body is not valid JSON")
                return None

        # -- routes --------------------------------------------------------------
        def _guarded(self, route: Callable[[], None]) -> None:
            """Last line of defence: an unexpected failure becomes one fixed 500, never a value, a message or a traceback."""
            try:
                route()
            except Exception:  # noqa: BLE001 - boundary on purpose: the cause may hold a value the user typed
                app.access_log.append("internal_error")
                if getattr(self, "_streaming", False):
                    return  # the status line is gone; closing the connection is all that is left
                with contextlib.suppress(OSError):
                    self._error(500, "internal_error", "an internal error occurred; nothing about its cause is shown")

        def send_error(self, code, message=None, explain=None):
            """Never emit stdlib HTML error pages or internal messages."""
            body = _json_bytes({"error": {"type": "http_error", "message": f"HTTP {int(code)}"}})
            self._reply(int(code), body)

        def _method_not_allowed(self) -> None:
            if not self._local_guard(api=False):
                return
            self._discard_body()
            self._reply(405, _json_bytes({"error": {"type": "method_not_allowed", "message": "only GET and POST are allowed"}}), extra={"Allow": "GET, POST"})

        def do_GET(self):
            self._guarded(self._route_get)

        def do_POST(self):
            self._guarded(self._route_post)

        def do_PUT(self):
            self._guarded(self._method_not_allowed)

        def do_DELETE(self):
            self._guarded(self._method_not_allowed)

        def do_PATCH(self):
            self._guarded(self._method_not_allowed)

        def do_TRACE(self):
            self._guarded(self._method_not_allowed)

        def do_OPTIONS(self):
            self._guarded(self._method_not_allowed)

        def do_HEAD(self):
            self._guarded(self._method_not_allowed)

        def _route_get(self):
            path = urlsplit(self.path).path
            asset = cockpit.asset(path)
            if asset is not None:
                if self._local_guard(api=False):
                    self._reply(200, asset[1], asset[0])
                return
            if not path.startswith("/api/"):
                if not self._local_guard(api=False):
                    return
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
                self._reply(200, _json_bytes({"mode": app.mode, "modes": list(MODES), "upstream_hosts": sorted({urlsplit(u).hostname for u in config.upstreams.values()}),
                                              "fail_closed": config.fail_closed, "policy": config.policy.describe() if config.policy else None}))
            elif path == "/api/verify-chain":
                result = app.ledger.verify_chain()
                self._reply(200, _json_bytes({"status": result.status, "entries": result.entries, "head_hash": result.head_hash,
                                              "first_bad_seq": result.first_bad_seq, "reason": result.reason}))
            elif path == "/api/export-report":
                fmt = parse_qs(urlsplit(self.path).query).get("format", ["json"])[0]
                if fmt not in ("html", "json"):
                    self._error(400, "invalid_format", "format must be html or json")
                    return
                report = compliance_report.build_report(app.ledger, latency=app.latency.snapshot())
                if fmt == "html":
                    data, kind = compliance_report.render_html(report).encode("utf-8"), "text/html; charset=utf-8"
                else:
                    data, kind = compliance_report.render_json(report).encode("utf-8"), "application/json; charset=utf-8"
                self._reply(200, data, kind, {"Content-Disposition": f'attachment; filename="veritas_gate_audit_report.{fmt}"'})
            elif path == "/api/audit-status":
                sink = config.audit_sink
                self._reply(200, _json_bytes({"audit_only": app.mode == "AUDIT_ONLY", "audit_enabled": sink is not None, "redaction_mode": "fpe" if config.token_mode == "fpe" else "mask",
                                              "audit": sink.status() if sink is not None else None,
                                              "profile": app.profile.name, "supply_chain": {k: v for k, v in app.lock_status().items() if k not in {"verdict", "kid"}},
                                              "collector": config.collector.status() if config.collector is not None else None}))
            elif path == "/api/shadow-report":
                if config.audit_sink is None:
                    self._error(404, "audit_disabled", "start the proxy with --mode audit-only to collect the audit ledger")
                    return
                config.audit_sink.flush()
                page, _seal = shadow_report.render(shadow_report.window_summary(config.audit_sink.path, days=7), supply_chain=app.lock_status())
                self._reply(200, page.encode("utf-8"), "text/html; charset=utf-8", {"Content-Disposition": 'attachment; filename="shadow_ai_risk_report.html"'})
            elif path == "/api/export-siem":
                fmt = (parse_qs(urlsplit(self.path).query).get("format") or ["ocsf"])[0]
                if fmt not in ("ocsf", "cef"):
                    self._error(400, "invalid_format", "format must be ocsf or cef")
                else:
                    text, content_type = siem_exporter.export(app.ledger, fmt, __version__)
                    self._reply(200, text.encode("utf-8"), content_type, {"Content-Disposition": f'attachment; filename="veritas_gate_{fmt}.{"jsonl" if fmt == "ocsf" else "cef"}"'})
            elif path == "/api/cockpit/export-siem":
                fmt = (parse_qs(urlsplit(self.path).query).get("format") or ["jsonl"])[0]
                db = app.audit_db()
                if fmt not in ("cef", "jsonl"):
                    self._error(400, "invalid_format", "format must be cef or jsonl")
                elif db is None:
                    self._error(404, "audit_disabled", "no audit database yet: start audit-only mode and use your AI tools first")
                else:
                    text = siem_export.export(db, fmt, app.profile.name)
                    self._reply(200, text.encode("utf-8"), "text/plain; charset=utf-8",
                                {"Content-Disposition": f'attachment; filename="veritas_gate_siem.{"cef" if fmt == "cef" else "jsonl"}"'})
            elif path == "/api/cockpit/support-bundle":
                self._reply(200, app.support_zip(), "application/zip", {"Content-Disposition": 'attachment; filename="support_bundle.zip"'})
            elif path == "/api/clipboard-watch/status":
                self._reply(200, _json_bytes(app.watch_status()))
            elif path == "/api/snippets":
                self._reply(200, _json_bytes({"targets": snippets.render_all(host="127.0.0.1", port=self.server.server_address[1]), "labels": snippets.LABELS}))
            else:
                self._error(404, "not_found", "unknown path")

        def _route_post(self):
            path =urlsplit(self.path).path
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
            elif path == "/api/cockpit/config":
                body = self._read_json()
                if isinstance(body, dict) and all(isinstance(body.get(k), str) for k in ("mode", "profile", "redaction_mode")):
                    try:
                        self._reply(200, _json_bytes(app.apply_config(body["mode"], body["profile"], body["redaction_mode"])))
                    except ValueError as exc:
                        self._error(400, "invalid_config", str(exc))
                elif body is not None:
                    self._error(400, "invalid_body", 'expected {"mode": "audit-only"|"enforce", "profile": <profile>, "redaction_mode": "mask"|"fpe"}')
            elif path == "/api/clipboard-watch/toggle":
                body = self._read_json()
                if isinstance(body, dict) and isinstance(body.get("enabled"), bool) and body.get("mode") in WATCH_MODES:
                    try:
                        self._reply(200, _json_bytes(app.watch_toggle(body["mode"], body["enabled"])))
                    except OSError as exc:
                        self._error(503, "clipboard_unavailable", str(exc))
                elif body is not None:
                    self._error(400, "invalid_body", f'expected {{"mode": one of {list(WATCH_MODES)}, "enabled": true|false}}')
            elif path in ("/api/sanitize-file", "/api/unmask-file"):
                self._file_airlock(unmask=path.endswith("unmask-file"))
            elif path == "/api/test-sanitize":
                body = self._read_json()
                if isinstance(body, dict) and isinstance(body.get("text"), str):
                    vault = SessionVault(config.token_mode)
                    sanitized, counts = tokenize_json(body["text"], vault, rules=config.policy, enterprise_kinds=True, kinds=app.profile.kinds)
                    app.ledger.append(session_id=vault.session_id, provider="sandbox", mode=app.mode, counts=counts, action="REDACTED" if counts else "ALLOWED")
                    self._reply(200, _json_bytes({"sanitized": sanitized, "restored": detokenize_json(sanitized, vault), "counts": counts,
                                                  "high_risk": any(k in app.profile.stopping_kinds for k in counts)}))
                elif body is not None:
                    self._error(400, "invalid_body", 'expected {"text": "..."}')
            else:
                self._error(404, "not_found", "unknown path")

        def _file_error(self, status: int, code: str, message: str) -> None:
            file_airlock.record_rejection(app.ledger, mode=app.mode, code=code, session_id=secrets.token_hex(8))
            self._error(status, code, message)

        def _file_airlock(self, unmask: bool) -> None:
            """JSON {"filename", "content_base64", "session_id"?} in, masked (or restored) file as base64 out."""
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0:
                self._error(400, "invalid_body", "a JSON body is required")
                return
            if length > FILE_BODY_MAX:
                self._file_error(413, "FILE_TOO_LARGE", f"requests are limited to {FILE_BODY_MAX // (1024 * 1024)} MB")  # _error drains the body first
                return
            self._body_read = True
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                filename, encoded, session = body["filename"], body["content_base64"], body.get("session_id")
                if not isinstance(filename, str) or not isinstance(encoded, str) or not (session is None or (isinstance(session, str) and session.isalnum() and len(session) <= 64)):
                    raise TypeError("bad field types")
                data = base64.b64decode(encoded, validate=True)
            except (UnicodeDecodeError, ValueError, KeyError, TypeError, AttributeError, binascii.Error):
                self._error(400, "invalid_body", 'expected {"filename": "...", "content_base64": "...", "session_id": optional}')
                return
            vault = app.vault_for(session) if session else None
            if session and vault is None:
                self._error(404, "UNKNOWN_SESSION", "no vault for this session id (vaults live in memory until the proxy restarts)")
                return
            try:
                if unmask:
                    result = file_airlock.unmask_file_bytes(data, filename, vault) if vault is not None else None
                    if result is None:
                        self._error(400, "invalid_body", "session_id is required to restore a file")
                        return
                else:
                    vault = SessionVault(config.token_mode) if vault is None else vault
                    result = file_airlock.sanitize_file_bytes(data, filename, vault, config.policy)
            except file_airlock.AirlockError as exc:
                status = {"FILE_TOO_LARGE": 413, "UNSUPPORTED_FORMAT": 415}.get(exc.code, 422)
                self._file_error(status, exc.code, str(exc))
                return
            recorded = file_airlock.record_file_event(app.ledger, mode=app.mode, session_id=result.session_id, kind=result.kind,
                                                      counts=result.entity_counts, action="FILE_UNMASKED" if unmask else "FILE_MASKED")
            if not recorded and config.fail_closed:
                self._error(503, "audit_unavailable", "the audit ledger could not be written; nothing was released")
                return
            if not unmask:
                app.remember_vault(vault)
            self._reply(200, _json_bytes({"filename": filename, "kind": result.kind, "session_id": result.session_id, "entity_counts": result.entity_counts,
                                          "content_base64": base64.b64encode(result.data).decode("ascii")}))

        # -- the proxy itself ----------------------------------------------------
        def _log(self, vault: SessionVault, provider: str, mode: str, counts: dict[str, int], action: str) -> bool:
            try:
                app.ledger.append(session_id=vault.session_id, provider=provider, mode=mode, counts=counts, action=action)
            except (sqlite3.Error, OSError, ValueError):
                return False
            return True

        def _proxy(self, provider: str, path: str) -> None:
            body = self._read_json()
            if body is None:
                return
            started = time.perf_counter()
            rules = config.policy
            mode = rules.mode_for(self.headers.get(AGENT_HEADER), app.mode) if rules else app.mode
            vault = SessionVault(config.token_mode)
            if not provider_host_allowed(rules, config.upstreams[provider]):  # shadow-AI: nothing is screened, nothing is sent
                self._log(vault, provider, mode, {}, "PROVIDER_DENIED")
                self._error(403, "VERITAS_PROVIDER_DENIED", "this LLM provider host is not on the allowed_upstream_hosts list")
                return
            verdict = app.quotas.check(rules, self.headers.get(AGENT_HEADER), int(self.headers.get("Content-Length") or 0))
            if not verdict.allowed:
                self._log(vault, provider, mode, {}, "QUOTA_EXCEEDED")
                self._error(429, "VERITAS_QUOTA_EXCEEDED", f"agent quota exceeded ({verdict.reason}: {verdict.used}/{verdict.limit})")
                return
            try:
                outgoing, counts, action, blocked = screen_body(body, mode, vault, rules, kinds=app.profile.kinds, stop_kinds=app.profile.stopping_kinds)
            except (RecursionError, ValueError):
                if config.fail_closed:
                    self._error(503, "veritas_gate_unavailable", "screening failed; the request was not forwarded (fail_closed)")
                    return
                outgoing, counts, action, blocked = body, {}, "ALLOWED", False
            if config.audit_sink is not None and mode == "AUDIT_ONLY":
                config.audit_sink.observe(body, self.headers.get(AGENT_HEADER) or self.headers.get("User-Agent"), urlsplit(config.upstreams[provider]).hostname)
            inline_ms = (time.perf_counter() - started) * 1000
            if blocked:
                self._log(vault, provider, mode, counts, "BLOCKED")
                app.latency.add(inline_ms)
                self._error(403, "veritas_gate_blocked", "a high-risk secret or identifier was found; nothing left this machine", {"entities": counts})
                return
            try:
                host, port, ip, tls = resolve_upstream(config.upstreams[provider], config)
            except UpstreamRefused as exc:
                self._log(vault, provider, mode, counts, "UPSTREAM_ERROR")
                self._error(502, "upstream_refused", str(exc))
                return
            if not self._log(vault, provider, mode, counts, action) and config.fail_closed:  # audit trail first: no row, no request
                self._error(503, "veritas_gate_unavailable", "the audit ledger is unavailable; the request was not forwarded (fail_closed)")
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
                self._log(vault, provider, mode, counts, "UPSTREAM_ERROR")
                self._error(502, "upstream_unreachable", "the upstream LLM API could not be reached")
                return
            exfil_mode = {"AUDIT_ONLY": "audit", "REDACT_FORWARD": "redact", "BLOCK_ON_LEAK": "block"}[mode]
            try:
                content_type = upstream.getheader("Content-Type") or "application/octet-stream"
                if content_type.startswith("text/event-stream"):
                    streamed_ms, beacons, cut = self._stream(upstream, content_type, vault, exfil_mode)
                    inline_ms += streamed_ms
                    if beacons:
                        self._log(vault, provider, mode, {"EXFIL": beacons}, "BLOCKED" if cut else "AUDITED" if mode == "AUDIT_ONLY" else "EXFIL_BEACON")
                else:
                    raw = upstream.read(MAX_UPSTREAM_BODY)
                    if "json" in content_type:
                        restore_started = time.perf_counter()
                        try:
                            document = json.loads(raw.decode("utf-8"))
                        except (UnicodeDecodeError, ValueError):
                            document = None  # not JSON after all: forward the bytes untouched
                        if document is not None:
                            if len(vault) > 0:
                                document = detokenize_json(document, vault)
                            document, beacons = exfil_guard.sanitize_json(document, neutralise=mode != "AUDIT_ONLY")
                            if beacons:
                                self._log(vault, provider, mode, {"EXFIL": beacons}, "BLOCKED" if mode == "BLOCK_ON_LEAK" else "AUDITED" if mode == "AUDIT_ONLY" else "EXFIL_BEACON")
                                if mode == "BLOCK_ON_LEAK":
                                    self._error(403, "veritas_gate_blocked", "the model output contained a data-exfiltration beacon; nothing was delivered", {"entities": {"EXFIL": beacons}})
                                    return
                            raw = _json_bytes(document)
                        inline_ms += (time.perf_counter() - restore_started) * 1000
                    self._reply(upstream.status, raw, content_type)
            finally:
                connection.close()
                app.latency.add(inline_ms)

        def _stream(self, upstream: http.client.HTTPResponse, content_type: str, vault: SessionVault, exfil_mode: str) -> tuple[float, int, bool]:
            """Relay the SSE stream, restoring tokens live and neutralising beacons; returns (gate milliseconds, beacons, cut short?)."""
            self._streaming = True
            self.send_response(upstream.status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            detok = SSEDetokenizer(vault, exfil=exfil_mode)
            spent = 0.0
            try:
                while True:
                    chunk = upstream.read1(4096) if hasattr(upstream, "read1") else upstream.read(4096)
                    if not chunk:
                        break
                    tick = time.perf_counter()
                    pieces = detok.feed(chunk)
                    spent += (time.perf_counter() - tick) * 1000
                    for piece in pieces:
                        self.wfile.write(piece)
                        self.wfile.flush()
                    if detok.blocked:  # BLOCK_ON_LEAK: the marker was delivered, nothing after it is
                        return spent, detok.exfil_count, True
                for piece in detok.finish():
                    self.wfile.write(piece)
                self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                return spent, detok.exfil_count, False  # client went away; nothing more to restore
            return spent, detok.exfil_count, False

    return Handler


class _QuietServer(ThreadingHTTPServer):
    """A crashed handler is reported as one fixed line: the default prints the traceback, and with it the exception message, to stderr."""

    def handle_error(self, request, client_address) -> None:
        sys.stderr.write("veritas-gate: a request handler failed (details withheld)\n")


def _host_is_loopback(raw_host: str | None) -> bool:
    """Strict Host header check against DNS rebinding: allows 127.0.0.1, localhost, or [::1] with optional valid port."""
    if not raw_host:
        return False
    host = raw_host.strip()
    if not host or any(ch in host for ch in "@/?#\\\r\n\t "):
        return False
    try:
        parsed = urlsplit(f"http://{host}")
        _ = parsed.port
    except ValueError:
        return False
    return (parsed.hostname or "").lower() in LOOPBACK_NAMES


def _origin_is_allowed(origin: str | None) -> bool:
    """Allow absent Origin (non-browser CLI) or loopback http(s) Origin without userinfo."""
    if not origin:
        return True
    try:
        parsed = urlsplit(origin.strip())
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or parsed.username or parsed.password:
        return False
    return (parsed.hostname or "").lower() in LOOPBACK_NAMES


def _token_ok(given: str | None, expected: str) -> bool:
    """Constant-time comparison of the local API token (bytes, so a non-ASCII header can neither crash nor leak timing)."""
    return hmac.compare_digest((given or "").encode("utf-8", "surrogateescape"), expected.encode("utf-8"))


def create_server(config: ProxyConfig) -> tuple[ThreadingHTTPServer, ProxyApp]:
    app = ProxyApp(config)
    server = _QuietServer((config.host, config.port), make_handler(app))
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
        if app.watchdog is not None:
            app.watchdog.stop()
        server.server_close()
