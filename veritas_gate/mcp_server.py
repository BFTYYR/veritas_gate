"""VERITAS-GATE as a read-only MCP server over stdio (newline-delimited JSON-RPC 2.0). No port is opened.

    python -B -m veritas_gate mcp-serve [--db fleet.db] [--root <folder>]

stdout carries JSON-RPC messages and nothing else; every log line goes to stderr and holds no scanned text. Both protocol generations are served:

* 2026-07-28: stateless. `server/discover`, then `tools/list` and `tools/call` at any time; each result carries `"resultType": "complete"`.
* 2025-11-25: legacy handshake: `initialize`, the `notifications/initialized` notification, then the same tools.

Three read-only tools: `veritas_scan_text` (in memory: redacted preview and per-category counts, nothing is written or logged),
`veritas_verify_aegis_sig` (an aegis.lock.json and optional detached signature and public key, all inside --root) and
`veritas_chain_status` (the fleet database hash chain, opened read-only). Standard library only.
"""
from __future__ import annotations

import json
import re
import sqlite3
import sys
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import IO, Any

from veritas_gate import __version__
from veritas_gate.audit import aegis_sig, chain
from veritas_gate.engine.tokenizer import SessionVault, tokenize_text

LATEST = "2026-07-28"
LEGACY = "2025-11-25"
SUPPORTED = (LATEST, LEGACY)
MAX_LINE = 4 * 1024 * 1024  # one JSON-RPC message
MAX_TEXT = 2 * 1024 * 1024  # characters one scan accepts
PREVIEW_CHARS = 400
MAX_PEM = 8 * 1024

PARSE_ERROR, INVALID_REQUEST, METHOD_NOT_FOUND, INVALID_PARAMS, INTERNAL_ERROR = -32700, -32600, -32601, -32602, -32603

_SECRET_NAME = re.compile(r"(?i)^(\.env.*|.*\.key|.*\.p12|.*\.pfx|id_rsa.*|id_ed25519.*|.*\.db|.*\.sqlite3?)$")
_SECRET_DIRS = frozenset({"secrets", ".ssh", ".git", ".gnupg"})

TOOLS: tuple[dict[str, Any], ...] = (
    {
        "name": "veritas_scan_text",
        "title": "Scan text for sensitive values",
        "description": "Detects personal and secret values in the given text, in memory only. Returns per-category counts and a redacted preview; the raw values are never returned, stored or logged.",
        "inputSchema": {"type": "object", "properties": {"text": {"type": "string", "description": f"Text to scan, at most {MAX_TEXT} characters."}}, "required": ["text"], "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": False, "openWorldHint": False},
    },
    {
        "name": "veritas_verify_aegis_sig",
        "title": "Verify an AEGIS lock and its signature",
        "description": "Verifies aegis.lock.json inside the server --root, and when a signature file and a public key file are given, the detached ES256 signature over the lock seal. Paths are relative to --root; secret files are refused.",
        "inputSchema": {"type": "object", "properties": {
            "lock": {"type": "string", "description": "Lock path relative to --root (default aegis.lock.json)."},
            "sig": {"type": "string", "description": "Detached signature path relative to --root (for example aegis.lock.sig)."},
            "pubkey": {"type": "string", "description": "PUBLIC KEY PEM path relative to --root; a private key is refused."}}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "veritas_chain_status",
        "title": "Verify the fleet ledger hash chain",
        "description": "Read-only verify-chain of the fleet database given as --db: CHAIN_VALID with the entry count and tip hash, or CHAIN_TAMPERED with the first bad seq.",
        "inputSchema": {"type": "object", "properties": {"anchor": {"type": "string", "description": "Optional tip hash recorded earlier; a shorter or different chain is then reported as tampered."}}, "additionalProperties": False},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
)


class ToolError(Exception):
    """A tool refused or failed: reported inside the tool result (isError), not as a protocol error."""


class ParamsError(Exception):
    """The request parameters are malformed: reported as JSON-RPC -32602."""


def resolve_inside(root: Path, relative: str, *, label: str) -> Path:
    """`relative` as an existing regular file strictly inside `root`; raises ToolError for traversal, links, absolute paths and secret files."""
    if not isinstance(relative, str) or not relative or "\x00" in relative:
        raise ToolError(f"{label}: a relative file path is required")
    for flavour in (PurePosixPath(relative), PureWindowsPath(relative)):
        if flavour.is_absolute() or flavour.drive or flavour.root or ".." in flavour.parts:
            raise ToolError(f"{label}: path escapes --root")
    parts = [p for p in re.split(r"[\\/]+", relative) if p not in {"", "."}]
    if not parts:
        raise ToolError(f"{label}: a relative file path is required")
    if any(p.lower() in _SECRET_DIRS for p in parts[:-1]) or _SECRET_NAME.match(parts[-1]) or parts[-1].lower() in _SECRET_DIRS:
        raise ToolError(f"{label}: secret files are refused")
    candidate = root.joinpath(*parts)
    try:
        resolved = candidate.resolve(strict=True)
        resolved.relative_to(root.resolve())
    except (OSError, ValueError):
        raise ToolError(f"{label}: file not found inside --root") from None
    if candidate.is_symlink() or not resolved.is_file():
        raise ToolError(f"{label}: only regular files inside --root are read")
    return resolved


def _public_pem(path: Path) -> Path:
    """A `.pem` is only read when it is a PUBLIC KEY file: a private key (or anything else) is refused before it is parsed."""
    if path.suffix.lower() == ".pem":
        try:
            head = path.read_bytes()[: MAX_PEM + 1]
        except OSError:
            raise ToolError("pubkey: file not readable") from None
        if len(head) > MAX_PEM or b"PRIVATE" in head or b"BEGIN PUBLIC KEY" not in head:
            raise ToolError("pubkey: only a PUBLIC KEY PEM is read")
    return path


def tool_scan_text(arguments: dict, _context: Context) -> dict:
    text = arguments.get("text")
    if not isinstance(text, str):
        raise ParamsError("text must be a string")
    if len(text) > MAX_TEXT:
        raise ToolError(f"text is longer than {MAX_TEXT} characters")
    result = tokenize_text(text, SessionVault(), enterprise_kinds=True)
    counts = dict(sorted(result.counts.items()))
    return {"chars": len(text), "total": sum(counts.values()), "categories": counts, "high_risk": result.high_risk,
            "preview": result.text[:PREVIEW_CHARS], "preview_truncated": len(result.text) > PREVIEW_CHARS}


def tool_verify_aegis_sig(arguments: dict, context: Context) -> dict:
    unknown = set(arguments) - {"lock", "sig", "pubkey"}
    if unknown or any(not isinstance(arguments.get(k, ""), str) for k in ("lock", "sig", "pubkey")):
        raise ParamsError("lock, sig and pubkey are strings")
    lock = resolve_inside(context.root, arguments.get("lock") or "aegis.lock.json", label="lock")
    sig = resolve_inside(context.root, arguments["sig"], label="sig") if arguments.get("sig") else None
    pub = _public_pem(resolve_inside(context.root, arguments["pubkey"], label="pubkey")) if arguments.get("pubkey") else None
    result = aegis_sig.inspect_signed(lock, sig, pub)
    return {"status": result["status"], "signature_checked": sig is not None and pub is not None, **{k: v for k, v in result.items() if k != "status"}}


def tool_chain_status(arguments: dict, context: Context) -> dict:
    anchor = arguments.get("anchor")
    if set(arguments) - {"anchor"} or (anchor is not None and not isinstance(anchor, str)):
        raise ParamsError("anchor is an optional string")
    if context.db is None:
        raise ToolError("no --db was given to mcp-serve")
    try:
        return chain.verify(context.db, anchor or None).as_dict()
    except (OSError, ValueError) as exc:
        raise ToolError(f"cannot verify the chain: {type(exc).__name__}") from None


HANDLERS = {"veritas_scan_text": tool_scan_text, "veritas_verify_aegis_sig": tool_verify_aegis_sig, "veritas_chain_status": tool_chain_status}


class Context:
    def __init__(self, db: Path | None, root: Path) -> None:
        self.db = db
        self.root = root


def _error(request_id: Any, code: int, message: str) -> dict:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _server_info() -> dict:
    return {"name": "veritas-gate", "title": "VERITAS-GATE", "version": __version__}


def _tool_result(payload: dict, *, is_error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=True, sort_keys=True)}], "structuredContent": payload, "isError": is_error, "resultType": "complete"}


def dispatch(message: Any, context: Context) -> dict | None:
    """One decoded JSON-RPC message in, the response out (None for a notification)."""
    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0" or not isinstance(message.get("method"), str):
        return _error(message.get("id") if isinstance(message, dict) and isinstance(message.get("id"), (str, int)) else None, INVALID_REQUEST, "invalid request")
    method, params = message["method"], message.get("params", {})
    if "id" not in message:
        return None  # a notification (notifications/initialized, notifications/cancelled, ...) gets no reply
    request_id = message["id"]
    if isinstance(request_id, bool) or not isinstance(request_id, (str, int)):
        return _error(None, INVALID_REQUEST, "id must be a string or an integer")
    if not isinstance(params, dict):
        return _error(request_id, INVALID_PARAMS, "params must be an object")
    if method == "server/discover":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"supportedVersions": list(SUPPORTED), "serverInfo": _server_info(), "capabilities": {"tools": {}},
                                                              "instructions": "Read-only tools; nothing is written and no scanned value is logged.", "resultType": "complete"}}
    if method == "initialize":
        asked = params.get("protocolVersion")
        chosen = asked if asked in SUPPORTED else LEGACY
        return {"jsonrpc": "2.0", "id": request_id, "result": {"protocolVersion": chosen, "capabilities": {"tools": {"listChanged": False}}, "serverInfo": _server_info()}}
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": list(TOOLS), "resultType": "complete"}}
    if method == "tools/call":
        name, arguments = params.get("name"), params.get("arguments", {})
        if name not in HANDLERS:
            return _error(request_id, INVALID_PARAMS, f"unknown tool: {name if isinstance(name, str) else type(name).__name__}")
        if not isinstance(arguments, dict):
            return _error(request_id, INVALID_PARAMS, "arguments must be an object")
        try:
            payload = HANDLERS[name](arguments, context)
        except ParamsError as exc:
            return _error(request_id, INVALID_PARAMS, str(exc))
        except ToolError as exc:
            return {"jsonrpc": "2.0", "id": request_id, "result": _tool_result({"error": str(exc)}, is_error=True)}
        print(f"veritas-mcp: tools/call {name} ok", file=sys.stderr, flush=True)
        return {"jsonrpc": "2.0", "id": request_id, "result": _tool_result(payload)}
    return _error(request_id, METHOD_NOT_FOUND, f"method not found: {method[:80]}")


def _read_line(stream: IO[bytes]) -> bytes | None:
    """The next line (without its newline), b"" marking one that was too long (its rest is drained), None at end of input."""
    line = stream.readline(MAX_LINE + 1)
    if not line:
        return None
    if len(line) > MAX_LINE and not line.endswith(b"\n"):
        while True:
            rest = stream.readline(MAX_LINE)
            if not rest or rest.endswith(b"\n"):
                break
        return b"\x00TOO_LONG"
    return line.rstrip(b"\r\n")


def serve(stdin: IO[bytes], stdout: IO[bytes], context: Context) -> int:
    def send(response: dict) -> None:
        stdout.write(json.dumps(response, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")
        stdout.flush()

    while (raw := _read_line(stdin)) is not None:
        if not raw.strip():
            continue
        if raw == b"\x00TOO_LONG":
            send(_error(None, INVALID_REQUEST, "message too long"))
            continue
        try:
            message = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError, RecursionError):
            send(_error(None, PARSE_ERROR, "parse error"))
            continue
        try:
            response = dispatch(message, context)
        except (OSError, ValueError, LookupError, TypeError, AttributeError, RecursionError, sqlite3.Error) as exc:  # one bad message must not end the session
            print(f"veritas-mcp: internal error {type(exc).__name__}", file=sys.stderr, flush=True)
            response = _error(message.get("id") if isinstance(message, dict) and isinstance(message.get("id"), (str, int)) else None, INTERNAL_ERROR, "internal error")
        if response is not None:
            send(response)
    return 0


def run(db: str | None, root: str | None) -> int:
    context = Context(Path(db) if db else None, Path(root or ".").resolve())
    print(f"veritas-mcp {__version__} ready on stdio (protocols {', '.join(SUPPORTED)})", file=sys.stderr, flush=True)
    return serve(sys.stdin.buffer, sys.stdout.buffer, context)
