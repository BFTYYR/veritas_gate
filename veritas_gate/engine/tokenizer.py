"""Reversible, session-scoped tokenization: real value out, typed token (or format-preserving synthetic value) in.

The vault lives only in RAM, is keyed by a per-session CSPRNG secret and never serialises a real value.
`detokenize_text` restores whole texts; `StreamDetokenizer` restores token streams chunk by chunk without ever
emitting a half token, even when a chunk boundary falls inside one.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
import secrets
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from veritas_gate.engine import fpe_bridge
from veritas_gate.engine.detectors import HIGH_RISK_KINDS, Detection, PolicyLike, detect
from veritas_gate.engine.enterprise import BLOCK_KINDS, FPE_ONLY_KINDS
from veritas_gate.engine.stream_detokenizer import StreamDetokenizer as StreamDetokenizer
from veritas_gate.engine.stream_detokenizer import TokenIndex, scan_tokens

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
    _numeric: dict[str, str] = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if self.mode not in TOKEN_MODES:
            raise ValueError(f"mode must be one of {TOKEN_MODES}")

    def _fingerprint(self, kind: str, value: str) -> str:
        return hmac.new(self._key, f"{kind}\x00{value}".encode(), hashlib.sha256).hexdigest()

    def _fake(self, kind: str, value: str, attempt: int) -> str:
        """Keyed, deterministic fake for the kinds fpe_bridge shapes (TR IBAN, TCKN, e-mail, phone); a random same-shape value for the rest."""
        fake = fpe_bridge.shaped(self._key, kind, value, attempt)
        return fake if fake is not None else _synthetic(kind, value)

    def token_for(self, kind: str, value: str) -> str:
        fingerprint = self._fingerprint(kind, value)
        existing = self._by_fingerprint.get(fingerprint)
        if existing is not None:
            return existing
        self._counters[kind] = self._counters.get(kind, 0) + 1
        if self.mode == "token" or kind in BLOCK_KINDS:  # a code or contract block cannot keep its shape: it gets a short typed token
            token = f"«VG:{kind}:{self._counters[kind]:02d}»"
        else:
            attempt = 0
            token = self._fake(kind, value, attempt)
            while token in self._to_real or token == value:
                attempt += 1
                token = self._fake(kind, value, attempt)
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

    def mark_numeric(self, token: str, type_attr: str) -> None:
        """Remember that `token` replaced a numeric spreadsheet cell (`type_attr` is its original t attribute: "" or "n")."""
        self._numeric[token] = type_attr

    def numeric_origin(self, token: str) -> str | None:
        return self._numeric.get(token)

    def export_state(self) -> dict:
        """Everything needed to restore values later (used by the file CLI). Contains the real values: treat as secret."""
        return {"version": 1, "mode": self.mode, "session_id": self.session_id, "key": self._key.hex(), "counters": dict(self._counters),
                "pairs": {token: [self._kinds[token], real] for token, real in self._to_real.items()}, "numeric": dict(self._numeric)}

    @classmethod
    def from_state(cls, state: dict) -> SessionVault:
        vault = cls(mode=state["mode"], session_id=state["session_id"])
        vault._key = bytes.fromhex(state["key"])
        vault._counters = {str(k): int(v) for k, v in state["counters"].items()}
        vault._numeric = {str(k): str(v) for k, v in state.get("numeric", {}).items()}
        for token, (kind, real) in state["pairs"].items():
            vault._to_real[token], vault._kinds[token] = real, kind
            vault._by_fingerprint[vault._fingerprint(kind, real)] = token
        return vault


@dataclass(frozen=True)
class TokenizeResult:
    text: str
    counts: dict[str, int]
    detections: tuple[Detection, ...]

    @property
    def high_risk(self) -> bool:
        return any(kind in HIGH_RISK_KINDS for kind in self.counts)


def _json_container(text: str) -> dict | list | None:
    """A string that itself holds a JSON object/array (OpenAI tool_calls[].function.arguments), else None."""
    stripped = text.strip()
    if len(stripped) < 2 or stripped[0] not in "[{" or stripped[-1] not in "]}":
        return None
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return None
    return parsed if isinstance(parsed, (dict, list)) else None


def _merge(into: dict[str, int], more: dict[str, int]) -> None:
    for kind, n in more.items():
        into[kind] = into.get(kind, 0) + n


def scan_text(text: str, rules: PolicyLike | None = None, *, enterprise_kinds: bool = False, kinds: frozenset[str] | None = None) -> TokenizeResult:
    """Detect only (AUDIT_ONLY): text unchanged, counts filled."""
    found = detect(text, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)
    counts: dict[str, int] = {}
    for item in found:
        counts[item.kind] = counts.get(item.kind, 0) + 1
    return TokenizeResult(text, counts, tuple(found))


def tokenize_text(text: str, vault: SessionVault, rules: PolicyLike | None = None, *, enterprise_kinds: bool = False, kinds: frozenset[str] | None = None) -> TokenizeResult:
    found = detect(text, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)
    if vault.mode != "fpe":  # amounts and reference codes are only rewritten when the user chose format-preserving mode; mask mode leaves them
        found = [item for item in found if item.kind not in FPE_ONLY_KINDS]
    out, cursor, counts = [], 0, {}
    for item in found:
        out.append(text[cursor:item.start])
        out.append(vault.token_for(item.kind, item.value))
        cursor = item.end
        counts[item.kind] = counts.get(item.kind, 0) + 1
    out.append(text[cursor:])
    return TokenizeResult("".join(out), counts, tuple(found))


def tokenize_json(value: Any, vault: SessionVault, counts: dict[str, int] | None = None, rules: PolicyLike | None = None,
                  *, enterprise_kinds: bool = False, kinds: frozenset[str] | None = None) -> tuple[Any, dict[str, int]]:
    """Tokenize every string leaf of a JSON document (dict keys are structure and stay untouched).

    A string leaf that is itself a JSON document is parsed, tokenized structurally and re-serialised, so the
    escaped `arguments` string of an OpenAI tool call stays valid JSON.
    """
    counts = {} if counts is None else counts
    if isinstance(value, str):
        inner = _json_container(value)
        if inner is not None:
            local: dict[str, int] = {}
            clean, _ = tokenize_json(inner, vault, local, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)
            if local:
                _merge(counts, local)
                return json.dumps(clean, ensure_ascii=False, separators=(",", ":")), counts
        result = tokenize_text(value, vault, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)
        _merge(counts, result.counts)
        return result.text, counts
    if isinstance(value, list):
        return [tokenize_json(item, vault, counts, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)[0] for item in value], counts
    if isinstance(value, dict):
        return {key: tokenize_json(item, vault, counts, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)[0] for key, item in value.items()}, counts
    return value, counts


def scan_json(value: Any, counts: dict[str, int] | None = None, rules: PolicyLike | None = None, *, enterprise_kinds: bool = False, kinds: frozenset[str] | None = None) -> dict[str, int]:
    counts = {} if counts is None else counts
    if isinstance(value, str):
        found = scan_text(value, rules, enterprise_kinds=enterprise_kinds, kinds=kinds).counts
        if not found:
            inner = _json_container(value)
            if inner is not None:
                scan_json(inner, counts, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)
        _merge(counts, found)
    elif isinstance(value, list):
        for item in value:
            scan_json(item, counts, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)
    elif isinstance(value, dict):
        for item in value.values():
            scan_json(item, counts, rules, enterprise_kinds=enterprise_kinds, kinds=kinds)
    return counts


def _scan(buffer: str, tokens: Iterable[str], vault: SessionVault, final: bool, json_escape: bool = False) -> tuple[str, str]:
    """Replace whole tokens; hold back (not emit) a trailing fragment that could still grow into a token."""
    return scan_tokens(buffer, TokenIndex(tokens), final, vault.real_value, json_escape)


def detokenize_text(text: str, vault: SessionVault) -> str:
    return _scan(text, vault.tokens, vault, final=True)[0]


def detokenize_json(value: Any, vault: SessionVault) -> Any:
    if isinstance(value, str):
        if any(token in value for token in vault.tokens):
            inner = _json_container(value)
            if inner is not None:  # restore structurally so a value holding quotes or newlines cannot break the embedded JSON
                return json.dumps(detokenize_json(inner, vault), ensure_ascii=False, separators=(",", ":"))
        return detokenize_text(value, vault)
    if isinstance(value, list):
        return [detokenize_json(item, vault) for item in value]
    if isinstance(value, dict):
        return {key: detokenize_json(item, vault) for key, item in value.items()}
    return value
