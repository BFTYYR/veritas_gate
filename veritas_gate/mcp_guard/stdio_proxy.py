"""Transparent MCP firewall: wraps any stdio MCP server and screens JSON-RPC 2.0 traffic in both directions.

    python -m veritas_gate mcp-wrap --server-name files -- npx -y @modelcontextprotocol/server-filesystem .

client -> server (`tools/call` arguments): sensitive values become session tokens (REDACT_FORWARD), are only
recorded (AUDIT_ONLY), or, for a high-risk value in BLOCK_ON_LEAK, the call is answered with JSON-RPC error
-32001 VERITAS_POLICY_BLOCKED and not one byte reaches the server.
server -> client (results of tools/call, tools/list, resources/read, prompts/get): indirect prompt injection and
secrets are neutralised (REDACT_FORWARD), recorded (AUDIT_ONLY) or the whole result is replaced by an error
(BLOCK_ON_LEAK). Tokens the client sent are restored in what comes back. Every decision is one ledger row.

Framing is auto-detected per message: newline-delimited JSON (the MCP stdio standard) or LSP `Content-Length`.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
from typing import Any, BinaryIO

from veritas_gate.audit.ledger import MODES, Ledger
from veritas_gate.engine.detectors import HIGH_RISK_KINDS, PolicyLike, detect
from veritas_gate.engine.tokenizer import SessionVault, detokenize_json, scan_json, scan_text, tokenize_json
from veritas_gate.mcp_guard.idpi import ENVELOPE, count_idpi, neutralise_text
from veritas_gate.mcp_guard.launcher_guard import check_launcher
from veritas_gate.mcp_guard.toolguard import ToolRegistry

BLOCKED_CODE, AUDIT_CODE = -32001, -32002  # veri-kaynagi: JSON-RPC 2.0 sunucu hata araligi (-32000..-32099), VERITAS_POLICY_BLOCKED / VERITAS_AUDIT_UNAVAILABLE
MAX_FRAME = 16 * 1024 * 1024
SCREENED_RESPONSES = frozenset({"tools/call", "tools/list", "resources/read", "prompts/get"})
_SAFE_NAME = re.compile(r"[^A-Za-z0-9_-]")


def _clean(name: str, limit: int = 40) -> str:
    return _SAFE_NAME.sub("-", name)[:limit] or "x"


def mcp_provider(server: str, tool: str, direction: str) -> str:
    """Ledger `provider` field for an MCP event: mcp_<server>__<tool>__<c2s|s2c> (identifiers only, never a value)."""
    return f"mcp_{_clean(server)}__{_clean(tool)}__{direction}"


def parse_mcp_provider(provider: str) -> tuple[str, str, str] | None:
    if not provider.startswith("mcp_"):
        return None
    parts = provider[4:].split("__")
    return (parts[0], parts[1], parts[2]) if len(parts) == 3 else None


def _error(request_id: Any, code: int, message: str, data: dict | None = None) -> dict:
    error: dict[str, Any] = {"code": code, "message": message}
    if data:
        error["data"] = data
    return {"jsonrpc": "2.0", "id": request_id, "error": error}


class McpGuard:
    """Pure decision logic (no I/O except the ledger), so it can be tested without any process."""

    def __init__(self, ledger: Ledger, *, mode: str = "REDACT_FORWARD", server_name: str = "mcp", rules: PolicyLike | None = None,
                 fail_closed: bool = True, token_mode: str = "token") -> None:
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        self.ledger, self.mode, self.server_name, self.rules, self.fail_closed = ledger, mode, server_name, rules, fail_closed
        self.vault = SessionVault(token_mode)
        self._pending: dict[str, tuple[str, str]] = {}
        self.tools = ToolRegistry()
        self._lock = threading.Lock()

    # -- helpers -------------------------------------------------------------------
    def _record(self, tool: str, direction: str, counts: dict[str, int], action: str) -> bool:
        try:
            self.ledger.append(session_id=self.vault.session_id, provider=mcp_provider(self.server_name, tool, direction), mode=self.mode, counts=counts, action=action)
        except (sqlite3.Error, OSError, ValueError):
            return False
        return True

    @staticmethod
    def _key(request_id: Any) -> str:
        return json.dumps(request_id, sort_keys=True)

    # -- client -> server ----------------------------------------------------------
    def client_message(self, msg: Any) -> tuple[Any | None, dict | None]:
        """Returns (message to forward or None, error reply for the client or None)."""
        if not isinstance(msg, dict):
            return msg, None
        method, request_id = msg.get("method"), msg.get("id")
        params = msg.get("params")
        tool = str(params.get("name", "unknown")) if method == "tools/call" and isinstance(params, dict) else str(method or "")
        if request_id is not None and isinstance(method, str):
            with self._lock:
                self._pending[self._key(request_id)] = (method, tool)
        if method != "tools/call" or not isinstance(params, dict):
            return msg, None
        if tool in self.tools.blocked and self.mode != "AUDIT_ONLY":
            recorded = self._record(tool, "c2s", {}, "BLOCKED")
            return None, _error(request_id, BLOCKED_CODE, "VERITAS_TOOL_BLOCKED", {"tool": tool, "audited": recorded})
        arguments = params.get("arguments", {})
        try:
            counts = scan_json(arguments, rules=self.rules)
            if self.mode == "BLOCK_ON_LEAK" and any(kind in HIGH_RISK_KINDS for kind in counts):
                recorded = self._record(tool, "c2s", counts, "BLOCKED")
                return None, _error(request_id, BLOCKED_CODE, "VERITAS_POLICY_BLOCKED", {"entities": counts, "audited": recorded})
            if self.mode == "AUDIT_ONLY":
                clean, action = arguments, "AUDITED" if counts else "ALLOWED"
            else:
                clean, counts = tokenize_json(arguments, self.vault, rules=self.rules)
                action = "REDACTED" if counts else "ALLOWED"
        except (RecursionError, ValueError):
            if self.fail_closed:
                return None, _error(request_id, BLOCKED_CODE, "VERITAS_POLICY_BLOCKED", {"reason": "screening_failed"})
            return msg, None
        if not self._record(tool, "c2s", counts, action) and self.fail_closed:
            return None, _error(request_id, AUDIT_CODE, "VERITAS_AUDIT_UNAVAILABLE")
        forwarded = dict(msg)
        forwarded["params"] = {**params, "arguments": clean}
        return forwarded, None

    def client_raw(self, payload: bytes) -> bool:
        """Unparseable client bytes: forward only if clean, or in AUDIT_ONLY. Returns True when they may be forwarded."""
        counts = scan_text(payload.decode("utf-8", "replace"), self.rules).counts
        if not counts or self.mode == "AUDIT_ONLY":
            return True
        self._record("unparsed", "c2s", counts, "BLOCKED")
        return False

    # -- server -> client ----------------------------------------------------------
    def server_message(self, msg: Any) -> Any:
        if not isinstance(msg, dict) or "result" not in msg or "method" in msg:
            return msg
        with self._lock:
            method, tool = self._pending.pop(self._key(msg.get("id")), ("", ""))
        if method not in SCREENED_RESPONSES:
            return msg if len(self.vault) == 0 else {**msg, "result": detokenize_json(msg["result"], self.vault)}
        if method == "tools/list" and isinstance(msg["result"], dict) and isinstance(msg["result"].get("tools"), list):
            kept, poisoned, rug_pulled = self.tools.screen(msg["result"]["tools"], self.mode)
            recorded = all([self._record(n, "s2c", {"IDPI": hits}, "TOOL_POISONING") for n, hits in poisoned.items()]
                           + [self._record(n, "s2c", {}, "MCP_RUG_PULL_DETECTED") for n in rug_pulled])
            if not recorded and self.fail_closed:
                return _error(msg.get("id"), AUDIT_CODE, "VERITAS_AUDIT_UNAVAILABLE")
            msg = {**msg, "result": {**msg["result"], "tools": kept}}
        result = msg["result"]
        name = tool or method
        counts = scan_json(result, rules=self.rules)
        injections = count_idpi(result)
        recorded_counts = {**counts, **({"IDPI": injections} if injections else {})}
        risky = injections > 0 or any(kind in HIGH_RISK_KINDS for kind in counts)
        if self.mode == "BLOCK_ON_LEAK" and risky:
            recorded = self._record(name, "s2c", recorded_counts, "BLOCKED")
            return _error(msg.get("id"), BLOCKED_CODE, "VERITAS_POLICY_BLOCKED", {"idpi": injections, "entities": counts, "audited": recorded})
        if self.mode == "AUDIT_ONLY":
            action = "AUDITED" if recorded_counts else "ALLOWED"
        else:
            result = self._neutralise(result)
            action = "REDACTED" if recorded_counts else "ALLOWED"
        if not self._record(name, "s2c", recorded_counts, action) and self.fail_closed:
            return _error(msg.get("id"), AUDIT_CODE, "VERITAS_AUDIT_UNAVAILABLE")
        if len(self.vault) > 0:
            result = detokenize_json(result, self.vault)
        return {**msg, "result": result}

    def _neutralise(self, value: Any, in_text_block: bool = False) -> Any:
        """Redact server-originated secrets with a one-way marker and neutralise injections; warn above injected text."""
        if isinstance(value, str):
            found = [d for d in detect(value, self.rules) if d.kind in HIGH_RISK_KINDS]
            out, cursor = [], 0
            for item in found:
                out.append(value[cursor:item.start])
                out.append(f"[VERITAS-REDACTED:{item.kind}]")
                cursor = item.end
            out.append(value[cursor:])
            text, hits = neutralise_text("".join(out))
            return ENVELOPE + text if hits and in_text_block else text
        if isinstance(value, list):
            return [self._neutralise(item, in_text_block) for item in value]
        if isinstance(value, dict):
            is_text = value.get("type") == "text"
            return {key: self._neutralise(item, is_text and key == "text") for key, item in value.items()}
        return value


# ---------------------------------------------------------------- framing
class FrameReader:
    """Reads NDJSON lines or `Content-Length` frames from a binary stream, remembering which one each message used."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream

    def read(self) -> tuple[bytes, str] | None:
        while True:
            line = self.stream.readline()
            if not line:
                return None
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.lower().startswith(b"content-length:"):
                try:
                    length = int(stripped.split(b":", 1)[1])
                except ValueError:
                    return None
                if not 0 <= length <= MAX_FRAME:
                    return None
                while True:  # remaining headers up to the blank line
                    header = self.stream.readline()
                    if not header or not header.strip():
                        break
                return self.stream.read(length), "cl"
            return stripped, "nd"


def write_frame(stream: BinaryIO, payload: bytes, framing: str) -> None:
    if framing == "cl":
        stream.write(b"Content-Length: " + str(len(payload)).encode("ascii") + b"\r\n\r\n" + payload)
    else:
        stream.write(payload + b"\n")
    stream.flush()


def _dump(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def run_wrap(command: list[str], guard: McpGuard, *, stdin: BinaryIO | None = None, stdout: BinaryIO | None = None, stop_timeout: float = 10.0,
             allowed_binaries: tuple[str, ...] = ()) -> int:
    """Run `command` (shell=False) behind the guard until the client closes its input; returns the server's exit code."""
    check_launcher(command, allowed_binaries)  # CVE-2026-30623: refuse shells and unknown launchers before anything is executed
    client_in, client_out = stdin or sys.stdin.buffer, stdout or sys.stdout.buffer
    env = {**os.environ, "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1", "PYTHONIOENCODING": "utf-8"}
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, shell=False, env=env)  # argv list, never a shell
    out_lock = threading.Lock()
    client_gone = threading.Event()

    def to_client(obj: Any, framing: str) -> None:
        with out_lock:
            try:
                write_frame(client_out, _dump(obj), framing)
            except (BrokenPipeError, OSError):
                client_gone.set()

    def server_pump() -> None:
        reader = FrameReader(process.stdout)
        while (frame := reader.read()) is not None:
            payload, framing = frame
            try:
                parsed = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                with out_lock:
                    write_frame(client_out, payload, framing)
                continue
            screened = [guard.server_message(item) for item in parsed] if isinstance(parsed, list) else guard.server_message(parsed)
            to_client(screened, framing)

    pump = threading.Thread(target=server_pump, name="mcp-server-pump", daemon=True)
    pump.start()
    try:
        reader = FrameReader(client_in)
        while not client_gone.is_set() and (frame := reader.read()) is not None:
            payload, framing = frame
            try:
                parsed = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, ValueError):
                if guard.client_raw(payload):
                    _send_server(process, payload, framing)
                continue
            if isinstance(parsed, list):
                forward = []
                for item in parsed:
                    message, reply = guard.client_message(item)
                    if reply is not None:
                        to_client(reply, framing)
                    if message is not None:
                        forward.append(message)
                if forward and not _send_server(process, _dump(forward), framing):
                    break
            else:
                message, reply = guard.client_message(parsed)
                if reply is not None:
                    to_client(reply, framing)
                if message is not None and not _send_server(process, _dump(message), framing):
                    break
    finally:
        try:
            process.stdin.close()
        except OSError as exc:
            print(f"veritas-gate: server stdin already closed ({exc})", file=sys.stderr)
        try:
            process.wait(timeout=stop_timeout)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        pump.join(timeout=5)
    return process.returncode or 0


def _send_server(process: subprocess.Popen, payload: bytes, framing: str) -> bool:
    try:
        write_frame(process.stdin, payload, framing)
    except (BrokenPipeError, OSError):
        return False
    return True


__all__ = ["BLOCKED_CODE", "FrameReader", "McpGuard", "mcp_provider", "parse_mcp_provider", "run_wrap", "write_frame"]
