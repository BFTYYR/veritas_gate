"""Reversible, session-scoped tokenization: real value out, typed token (or format-preserving synthetic value) in.

The vault lives only in RAM, is keyed by a per-session CSPRNG secret and never serialises a real value.
`detokenize_text` restores whole texts; `StreamDetokenizer` restores token streams chunk by chunk without ever
emitting a half token, even when a chunk boundary falls inside one.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from veritas_gate.engine.detectors import HIGH_RISK_KINDS, Detection, detect

TOKEN_MODES = ("token", "fpe")
_DIGITS = "0123456789"
_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"


def _rand_digits(count: int) -> str:
    return "".join(secrets.choice(_DIGITS) for _ in range(count))


def _luhn_complete(prefix: str) -> str:
    total = 0
    for index, ch in enumerate(reversed(prefix)):
        n = int(ch)
        if index % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return prefix + str((10 - total % 10) % 10)


def _synthetic(kind: str, value: str) -> str:
    """A fresh random value with the same shape (and a valid checksum where the real one has one)."""
    if kind == "TCKN":
        while True:
            body = str(1 + secrets.randbelow(9)) + _rand_digits(8)
            d = [int(c) for c in body]
            tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
            candidate = body + str(tenth) + str((sum(d) + tenth) % 10)
            if candidate != value:
                return candidate
    if kind == "CARD":
        digits = re.sub(r"\D", "", value)
        fresh = _luhn_complete(digits[0] + _rand_digits(len(digits) - 2))
        it = iter(fresh)
        return "".join(next(it) if ch.isdigit() else ch for ch in value)
    if kind == "IBAN":
        compact = re.sub(r"\s+", "", value).upper()
        country, body_len = compact[:2], len(compact) - 4
        body = _rand_digits(body_len) if country == "TR" else "".join(secrets.choice("0123456789ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(body_len))
        rearranged = "".join(str(int(c, 36)) for c in body + country + "00")
        check = f"{98 - int(rearranged) % 97:02d}"
        fresh = country + check + body
        it = iter(fresh)
        return "".join(next(it) if not ch.isspace() else ch for ch in value)
    if kind == "PHONE":
        out, seen = [], 0
        for ch in value:
            if ch.isdigit():
                out.append(ch if seen < 2 else secrets.choice(_DIGITS))  # keep the country code / "05" mobile prefix
                seen += 1
            else:
                out.append(ch)
        return "".join(out)
    if kind == "EMAIL":
        return f"user{secrets.token_hex(4)}@example.invalid"
    # secrets: keep a recognisable prefix, randomise the rest with the same length and character classes
    prefix = re.match(r"^(?:sk-(?:proj-|ant-)?|gh[pousr]_|github_pat_|AIza|AKIA|ASIA|xox[baprs]-|[sr]k_(?:live|test)_|eyJ|-----BEGIN [A-Z ]*-----)", value)
    head = prefix.group(0) if prefix else ""
    return head + "".join(secrets.choice(_ALNUM) for _ in range(max(8, len(value) - len(head))))


@dataclass
class SessionVault:
    """Per-session mapping real value <-> token. Never persisted, never logged."""

    mode: str = "token"
    session_id: str = field(default_factory=lambda: secrets.token_hex(8))
    _key: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    _by_fingerprint: dict[str, str] = field(default_factory=dict, repr=False)
    _to_real: dict[str, str] = field(default_factory=dict, repr=False)
    _kinds: dict[str, str] = field(default_factory=dict, repr=False)
    _counters: dict[str, int] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.mode not in TOKEN_MODES:
            raise ValueError(f"mode must be one of {TOKEN_MODES}")

    def _fingerprint(self, kind: str, value: str) -> str:
        return hmac.new(self._key, f"{kind}\x00{value}".encode(), hashlib.sha256).hexdigest()

    def token_for(self, kind: str, value: str) -> str:
        fingerprint = self._fingerprint(kind, value)
        existing = self._by_fingerprint.get(fingerprint)
        if existing is not None:
            return existing
        self._counters[kind] = self._counters.get(kind, 0) + 1
        if self.mode == "token":
            token = f"«VG:{kind}:{self._counters[kind]:02d}»"
        else:
            token = _synthetic(kind, value)
            while token in self._to_real or token == value:
                token = _synthetic(kind, value)
        self._by_fingerprint[fingerprint] = token
        self._to_real[token] = value
        self._kinds[token] = kind
        return token

    @property
    def tokens(self) -> frozenset[str]:
        return frozenset(self._to_real)

    def real_value(self, token: str) -> str | None:
        return self._to_real.get(token)

    def kind_of(self, token: str) -> str | None:
        return self._kinds.get(token)

    def __len__(self) -> int:
        return len(self._to_real)


@dataclass(frozen=True)
class TokenizeResult:
    text: str
    counts: dict[str, int]
    detections: tuple[Detection, ...]

    @property
    def high_risk(self) -> bool:
        return any(kind in HIGH_RISK_KINDS for kind in self.counts)


def scan_text(text: str) -> TokenizeResult:
    """Detect only (AUDIT_ONLY): text unchanged, counts filled."""
    found = detect(text)
    counts: dict[str, int] = {}
    for item in found:
        counts[item.kind] = counts.get(item.kind, 0) + 1
    return TokenizeResult(text, counts, tuple(found))


def tokenize_text(text: str, vault: SessionVault) -> TokenizeResult:
    found = detect(text)
    out, cursor, counts = [], 0, {}
    for item in found:
        out.append(text[cursor:item.start])
        out.append(vault.token_for(item.kind, item.value))
        cursor = item.end
        counts[item.kind] = counts.get(item.kind, 0) + 1
    out.append(text[cursor:])
    return TokenizeResult("".join(out), counts, tuple(found))


def tokenize_json(value: Any, vault: SessionVault, counts: dict[str, int] | None = None) -> tuple[Any, dict[str, int]]:
    """Tokenize every string leaf of a JSON document (dict keys are structure and stay untouched)."""
    counts = {} if counts is None else counts
    if isinstance(value, str):
        result = tokenize_text(value, vault)
        for kind, n in result.counts.items():
            counts[kind] = counts.get(kind, 0) + n
        return result.text, counts
    if isinstance(value, list):
        return [tokenize_json(item, vault, counts)[0] for item in value], counts
    if isinstance(value, dict):
        return {key: tokenize_json(item, vault, counts)[0] for key, item in value.items()}, counts
    return value, counts


def scan_json(value: Any, counts: dict[str, int] | None = None) -> dict[str, int]:
    counts = {} if counts is None else counts
    if isinstance(value, str):
        for kind, n in scan_text(value).counts.items():
            counts[kind] = counts.get(kind, 0) + n
    elif isinstance(value, list):
        for item in value:
            scan_json(item, counts)
    elif isinstance(value, dict):
        for item in value.values():
            scan_json(item, counts)
    return counts


def _scan(buffer: str, tokens: Iterable[str], vault: SessionVault, final: bool) -> tuple[str, str]:
    """Replace whole tokens; hold back (not emit) a trailing fragment that could still grow into a token."""
    ordered = sorted(tokens, key=len, reverse=True)
    if not ordered:
        return buffer, ""
    first = {token[0] for token in ordered}
    out, i, n = [], 0, len(buffer)
    while i < n:
        if buffer[i] in first:
            hit = next((t for t in ordered if buffer.startswith(t, i)), None)
            if hit is not None:
                out.append(vault.real_value(hit) or hit)
                i += len(hit)
                continue
            if not final:
                tail = buffer[i:]
                if any(t.startswith(tail) and len(t) > len(tail) for t in ordered):
                    return "".join(out), tail
        out.append(buffer[i])
        i += 1
    return "".join(out), ""


def detokenize_text(text: str, vault: SessionVault) -> str:
    return _scan(text, vault.tokens, vault, final=True)[0]


class StreamDetokenizer:
    """Feed chunks as they arrive; `feed` returns text that is safe to emit now, `flush` returns what is still held."""

    def __init__(self, vault: SessionVault) -> None:
        self._vault = vault
        self._held = ""

    def feed(self, chunk: str) -> str:
        emitted, self._held = _scan(self._held + chunk, self._vault.tokens, self._vault, final=False)
        return emitted

    def flush(self) -> str:
        rest, self._held = self._held, ""
        return _scan(rest, self._vault.tokens, self._vault, final=True)[0]

    @property
    def pending(self) -> bool:
        return bool(self._held)


def detokenize_json(value: Any, vault: SessionVault) -> Any:
    if isinstance(value, str):
        return detokenize_text(value, vault)
    if isinstance(value, list):
        return [detokenize_json(item, vault) for item in value]
    if isinstance(value, dict):
        return {key: detokenize_json(item, vault) for key, item in value.items()}
    return value
