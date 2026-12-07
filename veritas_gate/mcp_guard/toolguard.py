"""`tools/list` screening: tool poisoning and rug-pull pinning.

Tool poisoning hides instructions in a tool's `description` or `inputSchema`, which the model reads as trusted.
A rug pull serves a harmless definition first and changes it later in the same session. The first `tools/list`
pins `sha256(name + description + inputSchema)` per tool; a later definition that differs is blocked."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from veritas_gate.mcp_guard.idpi import count_poison, neutralise_poison

SANITISED_MARK = "[VERITAS-GATE: description sanitised] "


def tool_digest(tool: dict) -> str:
    schema = json.dumps(tool.get("inputSchema"), sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((str(tool.get("name")) + str(tool.get("description", "")) + schema).encode("utf-8")).hexdigest()


def _clean_strings(value: Any) -> Any:
    if isinstance(value, str):
        return neutralise_poison(value)
    if isinstance(value, list):
        return [_clean_strings(item) for item in value]
    if isinstance(value, dict):
        return {key: _clean_strings(item) for key, item in value.items()}
    return value


def sanitize_tool(tool: dict) -> dict:
    clean = dict(tool)
    if isinstance(tool.get("description"), str):
        clean["description"] = SANITISED_MARK + neutralise_poison(tool["description"])
    if "inputSchema" in tool:
        clean["inputSchema"] = _clean_strings(tool["inputSchema"])
    return clean


class ToolRegistry:
    """Per-session memory of tool definitions and of the tools that must no longer be offered or called."""

    def __init__(self) -> None:
        self.pins: dict[str, str] = {}
        self.blocked: set[str] = set()
        self._seeded = False

    def screen(self, tools: list, mode: str) -> tuple[list, dict[str, int], list[str]]:
        """(tools to forward, {tool: poisoning hits}, [rug-pulled tools]). AUDIT_ONLY reports but forwards everything."""
        poisoned: dict[str, int] = {}
        rug_pulled: list[str] = []
        kept: list = []
        enforce = mode != "AUDIT_ONLY"
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                kept.append(tool)
                continue
            name, digest = tool["name"], tool_digest(tool)
            if enforce and name in self.blocked:
                continue
            pinned = self.pins.get(name)
            if self._seeded and pinned is not None and pinned != digest:
                rug_pulled.append(name)
                if enforce:
                    self.blocked.add(name)
                    continue
                kept.append(tool)
                continue
            self.pins.setdefault(name, digest)
            hits = count_poison(tool.get("description")) + count_poison(tool.get("inputSchema"))
            if hits:
                poisoned[name] = hits
                if mode == "BLOCK_ON_LEAK":
                    self.blocked.add(name)
                    continue
                if mode == "REDACT_FORWARD":
                    kept.append(sanitize_tool(tool))
                    continue
            kept.append(tool)
        self._seeded = True
        return kept, poisoned, rug_pulled
