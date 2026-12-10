"""Server-Sent-Events detokenizer for OpenAI chat/responses and Anthropic message streams.

Text deltas pass through one `StreamDetokenizer` per output channel, so a token split across two events
(`«VG:IB` + `AN:01»`) is held until it is whole and never leaks half-restored. Held text is flushed before the
terminal event of its channel (finish_reason / content_block_stop / message_stop / [DONE]) and at end of stream.
"""
from __future__ import annotations

import copy
import json
import re
from typing import Any

from veritas_gate.engine.exfil_guard import ExfilStreamFilter
from veritas_gate.engine.tokenizer import SessionVault, StreamDetokenizer

Path = tuple


def _get(obj: Any, path: Path) -> Any:
    for step in path:
        obj = obj[step]
    return obj


def _set(obj: Any, path: Path, value: str) -> None:
    parent = _get(obj, path[:-1])
    parent[path[-1]] = value


def _slots(obj: Any) -> list[tuple[str, Path]]:
    """(channel key, path to a streamed string) for every text-carrying field this event has."""
    found: list[tuple[str, Path]] = []
    if not isinstance(obj, dict):
        return found
    for index, choice in enumerate(obj.get("choices") or []):
        if isinstance(choice, dict) and isinstance(choice.get("text"), str):  # legacy completions
            found.append((f"c{index}.x", ("choices", index, "text")))
        delta = choice.get("delta") if isinstance(choice, dict) else None
        if not isinstance(delta, dict):
            continue
        if isinstance(delta.get("content"), str):
            found.append((f"c{index}", ("choices", index, "delta", "content")))
        if isinstance(delta.get("reasoning_content"), str):
            found.append((f"c{index}.r", ("choices", index, "delta", "reasoning_content")))
        for call_index, call in enumerate(delta.get("tool_calls") or []):
            if isinstance(call, dict) and isinstance((call.get("function") or {}).get("arguments"), str):
                found.append((f"c{index}.t{call_index}", ("choices", index, "delta", "tool_calls", call_index, "function", "arguments")))
    for cand_index, candidate in enumerate(obj.get("candidates") or []):  # Gemini
        content = candidate.get("content") if isinstance(candidate, dict) else None
        for part_index, part in enumerate((content.get("parts") if isinstance(content, dict) else None) or []):
            if isinstance(part, dict) and isinstance(part.get("text"), str):
                found.append((f"g{cand_index}.{part_index}", ("candidates", cand_index, "content", "parts", part_index, "text")))
    kind = obj.get("type")
    delta = obj.get("delta")
    if kind is None and isinstance(delta, str):  # bare {"delta": "..."} frames
        found.append(("d0", ("delta",)))
    if kind == "content_block_delta" and isinstance(delta, dict):
        for field in ("text", "partial_json", "thinking"):
            if isinstance(delta.get(field), str):
                found.append((f"b{obj.get('index', 0)}.{field}", ("delta", field)))
    if isinstance(kind, str) and kind.startswith("response.") and kind.endswith(".delta") and isinstance(delta, str):
        found.append((f"r{kind}:{obj.get('item_id', '')}:{obj.get('output_index', 0)}:{obj.get('content_index', 0)}", ("delta",)))
    return found


def _terminal_prefixes(obj: Any, data: str) -> list[str] | None:
    """Channel-key prefixes to flush before this event; [''] means all; None means not a terminal event."""
    if data == "[DONE]":
        return [""]
    if not isinstance(obj, dict):
        return None
    kind = obj.get("type")
    if kind == "content_block_stop":
        return [f"b{obj.get('index', 0)}."]
    if kind in ("message_stop", "response.completed", "response.output_text.done", "response.function_call_arguments.done"):
        return [""]
    done = [f"c{i}" for i, c in enumerate(obj.get("choices") or []) if isinstance(c, dict) and c.get("finish_reason")]
    done += [f"g{i}." for i, c in enumerate(obj.get("candidates") or []) if isinstance(c, dict) and c.get("finishReason")]
    return done or None


def is_json_channel(key: str) -> bool:
    """Channels that carry fragments of a JSON string (tool-call arguments), as opposed to prose."""
    return re.search(r"\.t\d+$", key) is not None or key.endswith(".partial_json") or "function_call_arguments" in key


class _Channel:
    """One output channel: token restore (JSON-escaped for tool arguments), then the beacon filter for prose."""

    def __init__(self, vault: SessionVault, key: str, exfil: str | None) -> None:
        json_mode = is_json_channel(key)
        self.detok = StreamDetokenizer(vault, json_escape=json_mode)
        self.exfil = ExfilStreamFilter(neutralise=exfil != "audit") if exfil and not json_mode else None

    def feed(self, text: str) -> str:
        restored = self.detok.feed(text)
        return self.exfil.feed(restored) if self.exfil else restored

    def flush(self) -> str:
        rest = self.detok.flush()
        if self.exfil:
            return self.exfil.feed(rest) + self.exfil.flush()
        return rest

    @property
    def pending(self) -> bool:
        return self.detok.pending or (self.exfil is not None and self.exfil.pending)


class SSEDetokenizer:
    """exfil: None (off), "audit" (count only), "redact" (replace beacons) or "block" (replace, then stop the stream)."""

    def __init__(self, vault: SessionVault, exfil: str | None = None) -> None:
        self._vault = vault
        self._exfil = exfil
        self._text = ""
        self._channels: dict[str, _Channel] = {}
        self._templates: dict[str, tuple[str, dict, Path]] = {}

    # -- public -----------------------------------------------------------------
    def feed(self, chunk: bytes | str) -> list[bytes]:
        merged = self._text + (chunk.decode("utf-8", "replace") if isinstance(chunk, bytes) else chunk)
        # SSE lines end in CRLF, LF or a lone CR. A trailing CR right after a line break closes an event; any other trailing CR may be the
        # first half of a CRLF, so it waits for the next chunk.
        hold = merged.endswith("\r") and not (len(merged) > 1 and merged[-2] in "\r\n")
        if hold:
            merged = merged[:-1]
        self._text = merged.replace("\r\n", "\n").replace("\r", "\n") + ("\r" if hold else "")
        out: list[bytes] = []
        while "\n\n" in self._text:
            block, self._text = self._text.split("\n\n", 1)
            out.extend(self._event(block))
        return out

    def finish(self) -> list[bytes]:
        out: list[bytes] = []
        self._text = self._text.replace("\r", "\n")
        if self._text.strip():
            out.extend(self._event(self._text))
        self._text = ""
        out.extend(self._flush(""))
        return out

    @property
    def exfil_count(self) -> int:
        return sum(channel.exfil.count for channel in self._channels.values() if channel.exfil is not None)

    @property
    def blocked(self) -> bool:
        return self._exfil == "block" and self.exfil_count > 0

    # -- internals --------------------------------------------------------------
    def _channel(self, key: str) -> _Channel:
        if key not in self._channels:
            self._channels[key] = _Channel(self._vault, key, self._exfil)
        return self._channels[key]

    def _flush(self, prefix: str) -> list[bytes]:
        out = []
        for key, detok in self._channels.items():
            if key.startswith(prefix) and detok.pending:
                rest = detok.flush()
                name, template, path = self._templates[key]
                synthetic = copy.deepcopy(template)
                for _key, other_path in _slots(synthetic):
                    _set(synthetic, other_path, "")  # only this channel carries text in the synthetic event
                _set(synthetic, path, rest)
                out.append(self._render(name, json.dumps(synthetic, ensure_ascii=False)))
        return out

    @staticmethod
    def _render(event_name: str, data: str, extra: list[str] | None = None) -> bytes:
        lines = ([f"event: {event_name}"] if event_name else []) + (extra or []) + [f"data: {line}" for line in data.split("\n")]
        return ("\n".join(lines) + "\n\n").encode("utf-8")

    def _event(self, block: str) -> list[bytes]:
        name, data_lines, other = "", [], []
        for line in block.split("\n"):
            if line.startswith("event:"):
                name = line[6:].strip()
            elif line.startswith("data:"):
                data_lines.append(line[5:].removeprefix(" "))
            elif line:
                other.append(line)
        if not data_lines:
            return [(block + "\n\n").encode("utf-8")]
        data = "\n".join(data_lines)
        try:
            obj = json.loads(data)
        except ValueError:
            obj = None
        out: list[bytes] = []
        terminal = _terminal_prefixes(obj, data)
        if terminal:
            for prefix in terminal:
                out.extend(self._flush(prefix))
        if obj is None:
            out.append(self._render(name, data, other))
            return out
        changed = False
        for key, path in _slots(obj):
            detok = self._channel(key)
            self._templates[key] = (name, copy.deepcopy(obj), path)
            _set(obj, path, detok.feed(_get(obj, path)))
            changed = True
        out.append(self._render(name, json.dumps(obj, ensure_ascii=False) if changed else data, other))
        return out
