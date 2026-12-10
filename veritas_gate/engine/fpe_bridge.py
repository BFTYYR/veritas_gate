"""Deterministic format-preserving tokenization (the "zero-knowledge" bridge): a real value goes out as a fake value of the same shape.

Pure standard library (`hmac`, `hashlib`, `secrets`); no C extension, no network. Digit strings go through a keyed, invertible Feistel
network (HMAC-SHA256 round function) so the same key and the same value always give the same fake value, and the key alone can turn it back:

* TR IBAN  -> a TR IBAN with a valid mod-97 check pair (the 22 body digits are permuted),
* TCKN     -> an 11 digit number with valid 10th/11th digits (the 9 body digits are permuted, first digit never 0),
* e-mail   -> ``anon_<12 hex>@redacted.local``,
* phone    -> same layout and country/mobile prefix, the remaining digits permuted,
* amounts and structured reference codes -> same punctuation, same letter case, digits and letters replaced.

`FpeSession` holds the reverse map in RAM only; `close()` wipes it. Every fake value differs from the real one and shares no run of six
digits with it. Kinds this module does not shape (card, API key, JWT, PEM, non-TR IBAN) return None so the caller falls back to its own
synthetic value.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field

from veritas_gate.engine.detectors import fold_text, iban_valid, tckn_valid

ROUNDS = 10
MIN_SHARED_RUN = 6
SUPPORTED_KINDS = ("IBAN", "TCKN", "EMAIL", "PHONE", "AMOUNT", "REF")
_MAX_ATTEMPTS = 64


def _round_value(key: bytes, tweak: int, rnd: int, other: int, width: int, modulus: int) -> int:
    message = f"{tweak}|{rnd}|{width}|{other}".encode("ascii")
    return int.from_bytes(hmac.new(key, message, hashlib.sha256).digest(), "big") % modulus


def feistel_digits(key: bytes, digits: str, tweak: int = 0, decrypt: bool = False) -> str:
    """Invertible keyed permutation of all digit strings of one length (two or more digits)."""
    if len(digits) < 2 or not digits.isascii() or not digits.isdigit():
        raise ValueError("feistel_digits needs two or more ASCII digits")
    left_width = len(digits) // 2
    right_width = len(digits) - left_width
    left_mod, right_mod = 10 ** left_width, 10 ** right_width
    left, right = int(digits[:left_width]), int(digits[left_width:])
    for rnd in (range(ROUNDS - 1, -1, -1) if decrypt else range(ROUNDS)):
        if rnd % 2 == 0:
            delta = _round_value(key, tweak, rnd, right, right_width, left_mod)
            left = (left - delta) % left_mod if decrypt else (left + delta) % left_mod
        else:
            delta = _round_value(key, tweak, rnd, left, left_width, right_mod)
            right = (right - delta) % right_mod if decrypt else (right + delta) % right_mod
    return f"{left:0{left_width}d}{right:0{right_width}d}"


def _walk(key: bytes, digits: str, tweak: int, decrypt: bool) -> str:
    """Cycle-walk so the permutation stays inside the strings whose first digit is not 0 (TCKN body)."""
    out = feistel_digits(key, digits, tweak, decrypt)
    while out[0] == "0":
        out = feistel_digits(key, out, tweak, decrypt)
    return out


def shares_run(first: str, second: str, length: int = MIN_SHARED_RUN) -> bool:
    """True when the two strings have a common substring of at least `length` characters."""
    if len(first) < length or len(second) < length:
        return False
    grams = {first[i:i + length] for i in range(len(first) - length + 1)}
    return any(second[i:i + length] in grams for i in range(len(second) - length + 1))


def _iban_check(body: str, country: str) -> str:
    rearranged = "".join(str(int(ch, 36)) for ch in body + country + "00")
    return f"{98 - int(rearranged) % 97:02d}"


def _lay_over(template: str, replacement: str, is_slot) -> str:
    """Write `replacement` into the slot characters of `template`, leave every other character where it is."""
    it = iter(replacement)
    return "".join(next(it) if is_slot(ch) else ch for ch in template)


def _fake_iban(key: bytes, value: str, tweak: int) -> str | None:
    compact = re.sub(r"\s+", "", value).upper()
    if not (compact.startswith("TR") and len(compact) == 26 and compact[4:].isdigit() and iban_valid(compact)):
        return None
    body = feistel_digits(key, compact[4:], tweak)
    fresh = "TR" + _iban_check(body, "TR") + body
    return _lay_over(value, fresh, lambda ch: not ch.isspace())


def _fake_tckn(key: bytes, value: str, tweak: int) -> str | None:
    if not tckn_valid(value):
        return None
    body = _walk(key, value[:9], tweak, False)
    d = [int(ch) for ch in body]
    tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
    return body + str(tenth) + str((sum(d) + tenth) % 10)


def _fake_email(key: bytes, value: str, tweak: int) -> str | None:
    if "@" not in value:
        return None
    tag = hmac.new(key, f"EMAIL\x00{tweak}\x00{value}".encode(), hashlib.sha256).hexdigest()[:12]
    return f"anon_{tag}@redacted.local"


def _phone_keep(digits: str) -> int:
    """Leading digits that stay: the country code, plus the mobile 5 of a Turkish +90 number (so the fake still looks like a mobile)."""
    return 3 if digits.startswith("905") and len(digits) >= 10 else 2


def _fake_phone(key: bytes, value: str, tweak: int) -> str | None:
    digits = re.sub(r"\D", "", value)
    if len(digits) < 8:
        return None
    keep = _phone_keep(digits)
    fresh = digits[:keep] + feistel_digits(key, digits[keep:], tweak)
    return _lay_over(value, fresh, str.isdigit)


def _stream(key: bytes, kind: str, value: str, tweak: int) -> bytes:
    return hmac.new(key, f"{kind}\x00{tweak}\x00{value}".encode(), hashlib.sha256).digest()


def _fake_amount(key: bytes, value: str, tweak: int) -> str | None:
    digit_count = sum(ch.isdigit() for ch in value)
    if digit_count < 2 or digit_count > 30:
        return None
    stream = iter(_stream(key, "AMOUNT", value, tweak))
    seen = 0
    out = []
    for ch in value:
        if not ch.isdigit():
            out.append(ch)
            continue
        raw = next(stream)
        out.append(str(1 + raw % 9) if seen == 0 else str(raw % 10))
        seen += 1
    return "".join(out)


def _fake_reference(key: bytes, value: str, tweak: int) -> str | None:
    if sum(ch.isalnum() for ch in value) < 4 or len(value) > 32:
        return None
    stream = iter(_stream(key, "REF", value, tweak))
    out = []
    for ch in value:
        if ch.isdigit():
            out.append(str(next(stream) % 10))
        elif ch.isascii() and ch.isalpha():
            letter = chr(ord("a") + next(stream) % 26)
            out.append(letter.upper() if ch.isupper() else letter)
        else:
            out.append(ch)
    return "".join(out)


_BUILDERS = {"IBAN": _fake_iban, "TCKN": _fake_tckn, "EMAIL": _fake_email, "PHONE": _fake_phone, "AMOUNT": _fake_amount, "REF": _fake_reference}


def format_preserving(key: bytes, kind: str, value: str, tweak: int = 0) -> str | None:
    """The single keyed candidate for (key, kind, value, tweak), or None when this module does not shape that kind/value.

    For IBAN, TCKN and PHONE this is a pure keyed permutation of the value's digits (plus the recomputed checksum), so for one key and
    one tweak it is a bijection: `restore_digits(key, kind, fake, tweak)` returns the value exactly, for every valid value, always.
    Nothing here is rejected or skipped: skipping a candidate would make the map depend on the value, and two values could then
    share one fake that no stateless inverse can tell apart. The "no shared digit run" rule lives in `shaped`, which records the tweak
    it used in the session map.
    """
    build = _BUILDERS.get(kind)
    if build is None:
        return None
    value = fold_text(value)  # look-alike digits and spaces are shaped like their ASCII twin; never a ValueError from the permutation
    return build(key, value, tweak)


def shaped(key: bytes, kind: str, value: str, attempt: int = 0) -> str | None:
    """Like `format_preserving`, but the candidate may neither equal the value nor share a run of six digits with it.

    Tries tweak `attempt`, `attempt + 1`, ...; the winning tweak is the caller's to remember (the session map stores the pair), which is
    what keeps the restore exact.
    """
    real_digits = re.sub(r"\D", "", fold_text(value))
    for tweak in range(attempt, attempt + _MAX_ATTEMPTS):
        fake = format_preserving(key, kind, value, tweak)
        if fake is None:
            return None
        if fake != fold_text(value) and not shares_run(re.sub(r"\D", "", fake), real_digits):
            return fake
    return None


def restore_digits(key: bytes, kind: str, fake: str, tweak: int = 0) -> str | None:
    """Stateless inverse for the permutation based kinds (IBAN, TCKN, PHONE) when the tweak that produced `fake` is known (0 by default)."""
    compact = re.sub(r"\s+", "", fake).upper()
    if kind == "IBAN" and compact.startswith("TR") and len(compact) == 26 and compact[4:].isdigit():
        body = feistel_digits(key, compact[4:], tweak, decrypt=True)
        return _lay_over(fake, "TR" + _iban_check(body, "TR") + body, lambda ch: not ch.isspace())
    if kind == "TCKN" and tckn_valid(fake):
        body = _walk(key, fake[:9], tweak, True)
        d = [int(ch) for ch in body]
        tenth = ((d[0] + d[2] + d[4] + d[6] + d[8]) * 7 - (d[1] + d[3] + d[5] + d[7])) % 10
        return body + str(tenth) + str((sum(d) + tenth) % 10)
    if kind == "PHONE":
        digits = re.sub(r"\D", "", fake)
        if len(digits) >= 8:
            keep = _phone_keep(digits)
            return _lay_over(fake, digits[:keep] + feistel_digits(key, digits[keep:], tweak, decrypt=True), str.isdigit)
    return None


@dataclass
class FpeSession:
    """Session-keyed mapping real <-> fake. Same value, same fake, for the whole session; `close()` forgets everything."""

    key: bytes = field(default_factory=lambda: secrets.token_bytes(32), repr=False)
    _forward: dict[tuple[str, str], str] = field(default_factory=dict, repr=False)
    _reverse: dict[str, tuple[str, str]] = field(default_factory=dict, repr=False)

    def protect(self, kind: str, value: str) -> str | None:
        """Fake value for `value`, or None when the kind or the value is not one this module shapes."""
        known = self._forward.get((kind, value))
        if known is not None:
            return known
        attempt = 0
        while attempt < _MAX_ATTEMPTS:
            fake = shaped(self.key, kind, value, attempt)
            if fake is None:
                return None
            if fake not in self._reverse:
                self._forward[(kind, value)] = fake
                self._reverse[fake] = (kind, value)
                return fake
            attempt += 1
        return None

    def real_value(self, fake: str) -> str | None:
        found = self._reverse.get(fake)
        return found[1] if found else None

    def restore_text(self, text: str) -> str:
        """Put the real values back into a text (longest fake value first, so one never eats part of another)."""
        for fake in sorted(self._reverse, key=len, reverse=True):
            text = text.replace(fake, self._reverse[fake][1])
        return text

    def __len__(self) -> int:
        return len(self._reverse)

    def close(self) -> None:
        self._forward.clear()
        self._reverse.clear()
        self.key = b""
