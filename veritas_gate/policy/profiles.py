"""Five named policy profiles: which detectors run, which of them stop a request, and the default mode and redaction style.

`default` changes nothing: every detector the v3.4 build has stays on, and `serve` behaves as before. The other four are sector starting
points. A flag given on the command line (`--mode`, `--redaction-mode`) always wins over the profile.
"""
from __future__ import annotations

from dataclasses import dataclass

from veritas_gate.engine.detectors import ALL_KINDS, HIGH_RISK_KINDS, LLM_RISK_KINDS

EXIT_BAD_PROFILE = 3
_SECRETS = frozenset({"PEM", "JWT", "APIKEY"})
_PII = frozenset({"IBAN", "CARD", "TCKN", "EMAIL", "PHONE"})


class ProfileError(ValueError):
    """The profile name is not one of PROFILE_NAMES."""


@dataclass(frozen=True)
class Profile:
    name: str
    summary: str
    mode: str | None  # None: leave the CLI default alone
    redaction: str | None  # "mask" | "fpe" | None
    kinds: frozenset[str] | None  # None: every detector
    block_kinds: frozenset[str] | None  # kinds that stop the request in BLOCK_ON_LEAK; None: the v3.4 set
    office_airlock: bool = False  # recommends the Office XML airlock for .docx / .xlsx hand-over

    @property
    def active_kinds(self) -> tuple[str, ...]:
        return tuple(kind for kind in ALL_KINDS if self.kinds is None or kind in self.kinds)

    @property
    def stopping_kinds(self) -> frozenset[str]:
        return LLM_RISK_KINDS if self.block_kinds is None else self.block_kinds

    def describe(self) -> dict:
        return {"name": self.name, "summary": self.summary, "mode": self.mode, "redaction": self.redaction,
                "detectors": list(self.active_kinds), "stops": sorted(self.stopping_kinds), "office_airlock": self.office_airlock}


PROFILES: dict[str, Profile] = {
    "default": Profile("default", "v3.4 behaviour, nothing overridden", None, None, None, None),
    "agency-code": Profile(
        "agency-code", "software agency: source code, API keys and secrets, reference codes and personal data, format-preserving",
        "BLOCK_ON_LEAK", "fpe", frozenset({"SOURCE_CODE", "REF"}) | _SECRETS | _PII, _SECRETS | frozenset({"IBAN", "CARD", "TCKN"})),
    "legal-nda": Profile(
        "legal-nda", "law firm: contract clauses, TCKN, IBAN, amounts and reference codes",
        "BLOCK_ON_LEAK", "fpe", frozenset({"CONTRACT_CLAUSE", "TCKN", "IBAN", "AMOUNT", "REF"}), frozenset({"CONTRACT_CLAUSE", "TCKN", "IBAN"})),
    "finance-kvkk": Profile(
        "finance-kvkk", "accountant and finance: TCKN, IBAN, card, amounts and reference codes; passive audit first, format-preserving",
        "AUDIT_ONLY", "fpe", frozenset({"TCKN", "IBAN", "CARD", "AMOUNT", "REF"}), frozenset({"TCKN", "IBAN", "CARD"}), office_airlock=True),
    "strict-all": Profile(
        "strict-all", "every built-in detector, enforce, nothing that is detected leaves the machine",
        "BLOCK_ON_LEAK", "fpe", None, frozenset(ALL_KINDS)),
}
PROFILE_NAMES = tuple(PROFILES)
assert HIGH_RISK_KINDS <= LLM_RISK_KINDS  # the default stop set is a superset of the v3.3 high-risk set


def get_profile(name: str | None) -> Profile:
    """The profile called `name` (None means `default`); an unknown name raises ProfileError with the valid names."""
    if name is None:
        return PROFILES["default"]
    try:
        return PROFILES[name]
    except KeyError:
        raise ProfileError(f"unknown profile {name!r}; choose one of: {', '.join(PROFILE_NAMES)}") from None
