"""Constant-memory streaming restore of tokens (typed `«VG:...»`, format-preserving fakes, anonymised e-mails) split across chunks.

One scan routine serves both the whole-text and the streaming path, so for any chunking of a text the concatenated stream output is
identical to restoring the whole text at once. Memory is bounded: after each `feed` at most `max_token_len - 1` characters stay held, and
only when they are a proper prefix of a longer token (a shorter token that is itself a prefix of a longer one waits for the longer one).
The stream is never searched backwards and never copied: held text is re-scanned together with the next chunk only.
"""
from __future__ import annotations

import json
from collections.abc import Callable, Iterable
from typing import Protocol


class TokenSource(Protocol):
    @property
    def tokens(self) -> frozenset[str]: ...

    def real_value(self, token: str) -> str | None: ...


class TokenIndex:
    """Tokens grouped by first character, longest first, plus the longest length (the size of the hold-back window)."""

    __slots__ = ("by_first", "max_len", "size")

    def __init__(self, tokens: Iterable[str]) -> None:
        ordered = sorted({token for token in tokens if token}, key=len, reverse=True)
        self.by_first: dict[str, list[str]] = {}
        for token in ordered:
            self.by_first.setdefault(token[0], []).append(token)
        self.max_len = len(ordered[0]) if ordered else 0
        self.size = len(ordered)


def scan_tokens(buffer: str, index: TokenIndex, final: bool, resolve: Callable[[str], str | None], json_escape: bool = False) -> tuple[str, str]:
    """Replace whole tokens in `buffer`; return (text safe to emit, held tail). `final` releases everything."""
    by_first = index.by_first
    if not by_first:
        return buffer, ""
    out: list[str] = []
    n, i, plain_from = len(buffer), 0, 0
    window = n - index.max_len + 1  # only a start position at or after this can still grow into a token
    while i < n:
        candidates = by_first.get(buffer[i])
        if candidates is None:
            i += 1
            continue
        if not final and i >= window:
            tail = buffer[i:]
            if any(len(token) > len(tail) and token.startswith(tail) for token in candidates):
                out.append(buffer[plain_from:i])
                return "".join(out), tail
        hit = next((token for token in candidates if buffer.startswith(token, i)), None)
        if hit is None:
            i += 1
            continue
        real = resolve(hit)
        real = hit if real is None else real
        out.append(buffer[plain_from:i])
        out.append(json.dumps(real, ensure_ascii=False)[1:-1] if json_escape else real)
        i += len(hit)
        plain_from = i
    out.append(buffer[plain_from:])
    return "".join(out), ""


class StreamDetokenizer:
    """Feed chunks as they arrive; `feed` returns text that is safe to emit now, `flush` returns what is still held.

    json_escape=True is for fragments of a JSON string (streamed tool-call arguments): a restored value is escaped with json.dumps
    (quotes, backslashes, newlines) so the re-assembled document is still valid JSON.
    """

    def __init__(self, vault: TokenSource, json_escape: bool = False) -> None:
        self._vault = vault
        self._held = ""
        self._json_escape = json_escape
        self._index = TokenIndex(())
        self._seen = -1

    def _current(self) -> TokenIndex:
        size = len(self._vault) if hasattr(self._vault, "__len__") else len(self._vault.tokens)
        if size != self._seen:
            self._index, self._seen = TokenIndex(self._vault.tokens), size
        return self._index

    def feed(self, chunk: str) -> str:
        emitted, self._held = scan_tokens(self._held + chunk, self._current(), False, self._vault.real_value, self._json_escape)
        return emitted

    def flush(self) -> str:
        rest, self._held = self._held, ""
        return scan_tokens(rest, self._current(), True, self._vault.real_value, self._json_escape)[0]

    @property
    def pending(self) -> bool:
        return bool(self._held)

    @property
    def held_len(self) -> int:
        return len(self._held)
