"""Read-only check of an `aegis.lock.json` supply-chain lock (standard library only; no import from, and no dependency on, aegis).

Frozen contract `aegis.lock/1`, top level exactly: schema, tool_version, subject, files, graph, seal.

    files[path] = {sha256, size, capabilities{capability: severity}}
    graph       = {capability_levels (7 keys, severity or null), finding_keys (sorted list), mcp_tools {"server/tool": sha256}, verdict ALLOW|WARN|BLOCK_PR}
    seal        = keyless SHA-256 integrity seal (detects change; it is not a cryptographic signature of the source): SHA-256 of json.dumps(document without "seal", sort_keys=True, ensure_ascii=False, separators=(",", ":")) as UTF-8

`tool_version` is never pinned: any non-empty string is accepted, it is covered by the seal. Capability names and the severity vocabulary
are not pinned either (this reader does not import aegis); a severity is any short non-empty label. It never writes, never follows a path
other than the one it is given, and never returns a file name, a value or a traceback.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

LOCK_SCHEMA = "aegis.lock/1"
MAX_LOCK_BYTES = 8 * 1024 * 1024
STATUSES = ("VERIFIED", "VERIFIED_SIGNED", "TAMPERED", "NOT_CONFIGURED")  # VERIFIED_SIGNED is set by audit/aegis_sig.py
VERDICTS = ("ALLOW", "WARN", "BLOCK_PR")
CAPABILITY_LEVEL_COUNT = 7
TOP_KEYS = frozenset({"schema", "tool_version", "subject", "files", "graph", "seal"})
FILE_KEYS = frozenset({"sha256", "size", "capabilities"})
GRAPH_KEYS = frozenset({"capability_levels", "finding_keys", "mcp_tools", "verdict"})
_HEX = frozenset("0123456789abcdef")
_MAX_LABEL = 64


def _summary(status: str, files: int = 0, capabilities: int = 0, seal: str = "") -> dict:
    return {"status": status, "locked_files": files, "capability_count": capabilities, "seal_short": seal[:12]}


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def _hex64(value: object) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= _HEX


def _label(value: object) -> bool:
    return isinstance(value, str) and 0 < len(value) <= _MAX_LABEL


def _files_ok(files: object) -> bool:
    if not isinstance(files, dict):
        return False
    for path, entry in files.items():
        if not (isinstance(path, str) and path) or not isinstance(entry, dict) or set(entry) != FILE_KEYS:
            return False
        size, caps = entry["size"], entry["capabilities"]
        if not _hex64(entry["sha256"]) or isinstance(size, bool) or not isinstance(size, int) or size < 0:
            return False
        if not isinstance(caps, dict) or not all(_label(name) and _label(level) for name, level in caps.items()):
            return False
    return True


def _graph_ok(graph: object) -> bool:
    if not isinstance(graph, dict) or set(graph) != GRAPH_KEYS:
        return False
    levels, findings, tools = graph["capability_levels"], graph["finding_keys"], graph["mcp_tools"]
    if not isinstance(levels, dict) or len(levels) != CAPABILITY_LEVEL_COUNT:
        return False
    if not all(_label(name) and (level is None or _label(level)) for name, level in levels.items()):
        return False
    if not isinstance(findings, list) or not all(isinstance(item, str) for item in findings) or findings != sorted(findings):
        return False
    if not isinstance(tools, dict) or not all(isinstance(name, str) and name and _hex64(digest) for name, digest in tools.items()):
        return False  # mcp_tools: {"<server>/<tool>": sha256 hex}
    return graph["verdict"] in VERDICTS


def _structure_ok(document: dict) -> bool:
    if set(document) != TOP_KEYS or document["schema"] != LOCK_SCHEMA:
        return False
    version, subject = document["tool_version"], document["subject"]
    if not _label(version) or not ((isinstance(subject, str) and subject) or isinstance(subject, dict)):
        return False
    return _hex64(document["seal"]) and _files_ok(document["files"]) and _graph_ok(document["graph"])


def inspect_lock(path: str | Path | None) -> dict:
    """verify_lock's four keys plus `verdict` (the lock's own ALLOW|WARN|BLOCK_PR when VERIFIED, else the empty string)."""
    base = {**_summary("NOT_CONFIGURED"), "verdict": ""}
    if path is None:
        return base
    target = Path(path)
    try:
        if not target.is_file():
            return base
        if target.stat().st_size > MAX_LOCK_BYTES:
            return {**_summary("TAMPERED"), "verdict": ""}
        document = json.loads(target.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError, RecursionError):
        return {**_summary("TAMPERED"), "verdict": ""}
    if not isinstance(document, dict) or not _structure_ok(document):
        return {**_summary("TAMPERED"), "verdict": ""}
    seal = document["seal"]
    body = {key: value for key, value in document.items() if key != "seal"}
    if hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest() != seal:
        return {**_summary("TAMPERED", seal=seal), "verdict": ""}
    levels = document["graph"]["capability_levels"]
    return {**_summary("VERIFIED", len(document["files"]), sum(1 for level in levels.values() if level), seal), "verdict": document["graph"]["verdict"]}


def verify_lock(path: str | Path | None) -> dict:
    """{"status", "locked_files", "capability_count", "seal_short"}: VERIFIED, TAMPERED (unreadable, malformed or seal mismatch) or NOT_CONFIGURED."""
    return {key: value for key, value in inspect_lock(path).items() if key != "verdict"}
