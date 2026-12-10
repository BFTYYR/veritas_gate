"""Read-only check of an `aegis.lock.json` supply-chain lock (standard library only; no import from, and no dependency on, aegis).

The lock carries its own seal: the SHA-256 of the canonical JSON of the document without the `seal` key. This module recomputes it and
reports a counts-only summary. It never writes, never follows a path other than the one it is given, and never returns a file name,
a value or a traceback.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

LOCK_SCHEMA = "aegis.lock/1"
MAX_LOCK_BYTES = 8 * 1024 * 1024
STATUSES = ("VERIFIED", "TAMPERED", "NOT_CONFIGURED")


def _summary(status: str, files: int = 0, capabilities: int = 0, seal: str = "") -> dict:
    return {"status": status, "locked_files": files, "capability_count": capabilities, "seal_short": seal[:12]}


def _canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def verify_lock(path: str | Path | None) -> dict:
    """{"status", "locked_files", "capability_count", "seal_short"}: VERIFIED, TAMPERED (unreadable, malformed or seal mismatch) or NOT_CONFIGURED."""
    if path is None:
        return _summary("NOT_CONFIGURED")
    target = Path(path)
    try:
        if not target.is_file():
            return _summary("NOT_CONFIGURED")
        if target.stat().st_size > MAX_LOCK_BYTES:
            return _summary("TAMPERED")
        document = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return _summary("TAMPERED")
    if not isinstance(document, dict) or document.get("schema") != LOCK_SCHEMA:
        return _summary("TAMPERED")
    seal, files, graph = document.get("seal"), document.get("files"), document.get("graph")
    if not isinstance(seal, str) or not isinstance(files, dict) or not isinstance(graph, dict):
        return _summary("TAMPERED")
    body = {key: value for key, value in document.items() if key != "seal"}
    if hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest() != seal:
        return _summary("TAMPERED", seal=seal)
    levels = graph.get("capability_levels")
    capabilities = sum(1 for level in levels.values() if level) if isinstance(levels, dict) else 0
    return _summary("VERIFIED", len(files), capabilities, seal)
