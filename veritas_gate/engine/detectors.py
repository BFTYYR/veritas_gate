"""PII and secret detectors with real checksum validation (stdlib only).

Every detector returns spans; a span is accepted only when its validator agrees (IBAN mod-97, TCKN mod-11,
Luhn card, JWT header shape), so dates, version numbers and money amounts are never touched.
"""
from __future__ import annotations

import base64
import json
import re
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from veritas_gate.engine import enterprise

HIGH_RISK_KINDS = frozenset({"APIKEY", "JWT", "PEM", "CARD", "IBAN", "TCKN", "CUSTOM"})
# Corporate crown jewels: a leak guard for the LLM proxy blocks on these too. The MCP guard does not (tools legitimately carry code).
ENTERPRISE_RISK_KINDS = frozenset({"SOURCE_CODE", "CONTRACT_CLAUSE"})
LLM_RISK_KINDS = HIGH_RISK_KINDS | ENTERPRISE_RISK_KINDS
ALL_KINDS = ("PEM", "JWT", "APIKEY", "IBAN", "CARD", "TCKN", "EMAIL", "PHONE", "CUSTOM", *enterprise.ENTERPRISE_KINDS)
PRIORITY = {"PEM": 100, "JWT": 95, "APIKEY": 90, "IBAN": 85, "CARD": 80, "TCKN": 75, "SOURCE_CODE": 72, "CONTRACT_CLAUSE": 71,
            "CUSTOM": 70, "EMAIL": 60, "AMOUNT": 55, "REF": 52, "PHONE": 50}


@dataclass(frozen=True)
class Detection:
    kind: str
    start: int
    end: int
    value: str


class PolicyLike(Protocol):
    def find(self, text: str) -> list[Detection]: ...


def fold_text(text: str) -> str:
    """Character-for-character fold so look-alike forms are validated like their ASCII twin (offsets never move).

    Any Unicode decimal digit (fullwidth, Arabic-Indic, ...) becomes its ASCII digit, any non-ASCII space (NBSP, thin, narrow, ideographic)
    becomes a plain space, and a character whose NFKC form is one ASCII character (fullwidth letters, "@") becomes that character.
    """
    if text.isascii():
        return text
    out = []
    for ch in text:
        if ch.isascii():
            out.append(ch)
        elif ch.isdecimal():
            out.append(str(unicodedata.decimal(ch)))
        elif ch.isspace():
            out.append(" ")
        else:
            folded = unicodedata.normalize("NFKC", ch)
            out.append(folded if len(folded) == 1 and folded.isascii() else ch)
    return "".join(out)


# ---------------------------------------------------------------- validators
def iban_valid(raw: str) -> bool:
    iban = re.sub(r"\s+", "", raw).upper()
    if not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", iban):
        return False
    if iban.startswith("TR") and len(iban) != 26:
        return False
    rearranged = iban[4:] + iban[:4]
    digits = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(digits) % 97 == 1


def tckn_valid(raw: str) -> bool:
    if not re.fullmatch(r"[1-9]\d{10}", raw):
        return False
    d = [int(ch) for ch in raw]
    tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    return d[9] == tenth and d[10] == sum(d[:10]) % 10


_LUHN_EVEN = {str(d): d for d in range(10)}
_LUHN_ODD = {str(d): (d * 2 - 9 if d >= 5 else d * 2) for d in range(10)}


def luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19 and digits.isascii() and digits.isdigit()):
        return False
    total = sum(map(_LUHN_EVEN.__getitem__, digits[-1::-2])) + sum(map(_LUHN_ODD.__getitem__, digits[-2::-2]))
    return total % 10 == 0


def jwt_valid(raw: str) -> bool:
    try:
        header = raw.split(".")[0]
        decoded = base64.urlsafe_b64decode(header + "=" * (-len(header) % 4))
        return isinstance(json.loads(decoded), dict) and "alg" in json.loads(decoded)
    except (ValueError, UnicodeDecodeError):
        return False


def phone_valid(raw: str) -> bool:
    digits = re.sub(r"\D", "", raw)
    if raw.startswith("+"):
        return 8 <= len(digits) <= 15
    return len(digits) == 11 and digits.startswith("05")


# ---------------------------------------------------------------- detectors
_RE_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----)?")
_RE_JWT = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}")
_RE_KEYS = (
    re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{20,}"),                       # OpenAI / Anthropic (sk-proj-, sk-ant-)
    re.compile(r"(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9]{36,}"),                    # GitHub classic tokens
    re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{22,}"),                   # GitHub fine-grained
    re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}"),                         # Google API
    re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[0-9A-Z]{16}(?![A-Z0-9])"),             # AWS access key id
    re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}"),                    # Slack
    re.compile(r"(?<![A-Za-z0-9_])[sr]k_(?:live|test)_[A-Za-z0-9]{16,}"),           # Stripe
)
_RE_BEARER = re.compile(r"\bBearer\s+([A-Za-z0-9._~+/=-]{16,})")
_RE_IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{2,4}){3,8}(?![A-Za-z0-9])")
_RE_CARD = re.compile(r"(?<!\d)\d{1,4}(?:[ -]\d{1,4}){2,6}(?!\d)|(?<!\d)\d{13,19}(?!\d)")
_RE_TCKN = re.compile(r"(?<![\d+-])(?<!\d[.,])[1-9]\d{10}(?!\d|[.,]\d)")
_RE_EMAIL = re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,16}(?![A-Za-z0-9-])")
_RE_PHONE = re.compile(
    r"(?<![\w+])(\+[1-9]\d{7,14}(?!\d)"                                             # compact E.164
    r"|\+[1-9]\d{0,2}(?:[\s.-]?\(?\d{1,4}\)?){2,5}(?!\d)"                           # spaced / dotted / dashed international
    r"|0\s?\(?5\d{2}\)?[\s.-]?\d{3}[\s.-]?\d{2}[\s.-]?\d{2}(?!\d))"                 # Turkish national mobile
)


_RE_ALNUM_GROUP = re.compile(r"[A-Z0-9]+")
_RE_DIGIT_GROUP = re.compile(r"\d+")


def _windowed(text: str, regex: re.Pattern, group_re: re.Pattern, check: Callable[[str], bool], kind: str) -> list[Detection]:
    """Try the longest run of groups first, then shorter ones, so a valid value next to extra digits is still found."""
    found: list[Detection] = []
    for match in regex.finditer(text):
        spans = [(m.start(), m.end()) for m in group_re.finditer(text, match.start(), match.end())]
        accepted = False
        for i in range(len(spans)):
            start = spans[i][0]
            for j in range(len(spans), i, -1):
                end = spans[j - 1][1]
                candidate = text[start:end]
                if check(candidate):
                    found.append(Detection(kind, start, end, candidate))
                    accepted = True
                    break
            if accepted:
                break
    return found


_RE_KEY_FILTERS = (
    (("sk-",), _RE_KEYS[0]),
    (("gh",), _RE_KEYS[1]),
    (("github_pat_",), _RE_KEYS[2]),
    (("AIza",), _RE_KEYS[3]),
    (("AKIA", "ASIA"), _RE_KEYS[4]),
    (("xox",), _RE_KEYS[5]),
    (("_live_", "_test_"), _RE_KEYS[6]),
)


def _card_windowed(text: str) -> list[Detection]:
    """Skip impossible digit counts (< 13 or > 19) before slicing or running Luhn checks."""
    found: list[Detection] = []
    luhn_cache: dict[str, bool] = {}
    for match in _RE_CARD.finditer(text):
        m_start = match.start()
        m_end = match.end()
        raw = match.group(0)
        if " " not in raw and "-" not in raw:
            ok = luhn_cache.get(raw)
            if ok is None:
                ok = luhn_valid(raw)
                luhn_cache[raw] = ok
            if ok:
                found.append(Detection("CARD", m_start, m_end, raw))
            continue
        spans: list[tuple[int, int]] = []
        parts: list[str] = []
        prefix = [0]
        for gm in _RE_DIGIT_GROUP.finditer(text, m_start, m_end):
            gs, ge = gm.start(), gm.end()
            spans.append((gs, ge))
            parts.append(text[gs:ge])
            prefix.append(prefix[-1] + (ge - gs))
        all_digits = "".join(parts)
        n_spans = len(spans)
        accepted = False
        for i in range(n_spans):
            pi = prefix[i]
            start = spans[i][0]
            for j in range(n_spans, i, -1):
                total_digits = prefix[j] - pi
                if total_digits < 13:
                    break
                if total_digits > 19:
                    continue
                digits = all_digits[pi:prefix[j]]
                ok = luhn_cache.get(digits)
                if ok is None:
                    ok = luhn_valid(digits)
                    luhn_cache[digits] = ok
                if ok:
                    end = spans[j - 1][1]
                    found.append(Detection("CARD", start, end, text[start:end]))
                    accepted = True
                    break
            if accepted:
                break
    return found


def _card_ok(candidate: str) -> bool:
    return luhn_valid(candidate.replace(" ", "").replace("-", ""))


def _free_segments(block: Detection, chosen: list[Detection]) -> list[Detection]:
    """A block detection minus the higher-priority detections inside it: only pieces long enough to matter are kept."""
    pieces: list[tuple[int, int]] = []
    cursor = block.start
    for other in sorted((c for c in chosen if c.start < block.end and c.end > block.start), key=lambda c: c.start):
        if other.start > cursor:
            pieces.append((cursor, other.start))
        cursor = max(cursor, other.end)
    if cursor < block.end:
        pieces.append((cursor, block.end))
    return [Detection(block.kind, s, e, block.value[s - block.start:e - block.start])
            for s, e in pieces if e - s >= enterprise.MIN_BLOCK_SEGMENT]


def _enterprise_raw(text: str, original: str) -> list[Detection]:
    raw = [Detection("AMOUNT", s, e, text[s:e]) for s, e in enterprise.find_amounts(text)]
    raw.extend(Detection("REF", s, e, text[s:e]) for s, e in enterprise.find_references(text))
    raw.extend(Detection("SOURCE_CODE", s, e, original[s:e]) for s, e in enterprise.find_source_code(text))
    raw.extend(Detection("CONTRACT_CLAUSE", s, e, original[s:e]) for s, e in enterprise.find_contract_clauses(text))
    return raw


def detect(text: str, rules: PolicyLike | None = None, *, enterprise_kinds: bool = False,
           kinds: frozenset[str] | None = None) -> list[Detection]:
    """All accepted, non-overlapping detections in text order (higher priority wins an overlap).

    `enterprise_kinds` adds SOURCE_CODE, CONTRACT_CLAUSE, AMOUNT and REF (the LLM proxy and the audit ledger switch it on). A block
    kind never swallows a secret or an identity number: it is cut around them, and the pieces that remain are detected on their own.

    Matching runs on a folded copy (see `fold_text`), so a fullwidth or Arabic-Indic TCKN or an IBAN grouped with no-break spaces is caught
    like its ASCII twin; each detection's value is the folded (ASCII) form of the span, and offsets always refer to the original text.
    """
    original = text
    text = fold_text(text)
    raw: list[Detection] = []
    if "-----BEGIN " in text:
        for match in _RE_PEM.finditer(text):
            raw.append(Detection("PEM", match.start(), match.end(), match.group(0)))
    if "eyJ" in text:
        for match in _RE_JWT.finditer(text):
            if jwt_valid(match.group(0)):
                raw.append(Detection("JWT", match.start(), match.end(), match.group(0)))
    for tokens, regex in _RE_KEY_FILTERS:
        if any(tok in text for tok in tokens):
            raw.extend(Detection("APIKEY", m.start(), m.end(), m.group(0)) for m in regex.finditer(text))
    if "Bearer" in text:
        raw.extend(Detection("APIKEY", m.start(1), m.end(1), m.group(1)) for m in _RE_BEARER.finditer(text))
    raw.extend(_windowed(text, _RE_IBAN, _RE_ALNUM_GROUP, iban_valid, "IBAN"))
    if len(text) >= 13:
        raw.extend(_card_windowed(text))
    raw.extend(Detection("TCKN", m.start(), m.end(), m.group(0)) for m in _RE_TCKN.finditer(text) if tckn_valid(m.group(0)))
    if "@" in text:
        raw.extend(Detection("EMAIL", m.start(), m.end(), m.group(0)) for m in _RE_EMAIL.finditer(text))
    if "+" in text or "0" in text:
        raw.extend(Detection("PHONE", m.start(1), m.end(1), m.group(1)) for m in _RE_PHONE.finditer(text) if phone_valid(m.group(1)))

    if enterprise_kinds:
        raw.extend(_enterprise_raw(text, original))
    if kinds is not None:  # a policy profile switches detectors off before overlaps are resolved; company rules (CUSTOM) always stay
        raw = [item for item in raw if item.kind in kinds]
    if rules is not None:
        raw.extend(rules.find(original))
    raw.sort(key=lambda d: (-PRIORITY[d.kind], -(d.end - d.start), d.start))
    chosen: list[Detection] = []
    for item in raw:
        if item.kind in enterprise.BLOCK_KINDS:
            chosen.extend(_free_segments(item, chosen))
        elif all(item.end <= other.start or item.start >= other.end for other in chosen):
            chosen.append(item)
    chosen.sort(key=lambda d: d.start)
    return chosen
