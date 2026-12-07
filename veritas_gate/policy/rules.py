"""Company policy loaded from `veritas_policy.json`.

    {"exact_terms": ["Operation Falcon"],
     "custom_patterns": [{"name": "ticket", "pattern": "VG-\\d{5}"}],
     "agents": {"support-bot": "BLOCK_ON_LEAK", "dev-agent": "REDACT_FORWARD"}}

Exact terms match case-insensitively on word boundaries. Custom patterns are compiled only after a ReDoS screen
(length cap, quantifier cap, no nested or alternated quantified groups, no back-references, no empty matches).
Everything a rule finds is reported as kind CUSTOM and treated as high risk.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from veritas_gate.audit.ledger import MODES
from veritas_gate.engine.detectors import Detection

MAX_POLICY_BYTES = 256 * 1024
MAX_TERMS, MAX_PATTERNS, MAX_AGENTS = 500, 50, 100
MAX_PATTERN_LEN, MAX_QUANTIFIERS, MAX_REPEAT = 200, 12, 200  # veri-kaynagi: ReDoS savunma tavanlari, kurumsal politika dosyasi icin
BINARY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,39}$")
AGENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_QUANTIFIED_GROUP = re.compile(r"\(((?:[^()\\]|\\.)*)\)\s*(?:[+*]|\{)")
_REPEAT = re.compile(r"\{(\d*)(?:,(\d*))?\}")
_BACKREF = re.compile(r"\\[1-9]|\(\?P=|\(\?\(")


class PolicyError(ValueError):
    """The policy file is malformed or contains a pattern that is not safe to run."""


def check_pattern(pattern: str) -> re.Pattern:
    """Compile `pattern` or raise PolicyError if it could be abused for catastrophic backtracking."""
    if not isinstance(pattern, str) or not 1 <= len(pattern) <= MAX_PATTERN_LEN:
        raise PolicyError(f"pattern length must be 1..{MAX_PATTERN_LEN}")
    if _BACKREF.search(pattern):
        raise PolicyError("back-references and conditionals are not allowed")
    for group in _QUANTIFIED_GROUP.finditer(pattern):
        inner = re.sub(r"\\.", "", group.group(1))
        if any(mark in inner for mark in "|+*{"):
            raise PolicyError("a repeated group may not contain alternation or another quantifier")
    plain = re.sub(r"\\.", "", pattern)
    if sum(plain.count(mark) for mark in "+*?") + len(_REPEAT.findall(plain)) > MAX_QUANTIFIERS:
        raise PolicyError(f"at most {MAX_QUANTIFIERS} quantifiers per pattern")
    for low, high in _REPEAT.findall(plain):
        if max(int(low or 0), int(high or 0)) > MAX_REPEAT:
            raise PolicyError(f"repeat counts are capped at {MAX_REPEAT}")
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exc:
        raise PolicyError(f"invalid regular expression: {exc}") from exc
    if compiled.fullmatch(""):
        raise PolicyError("a pattern may not match the empty string")
    return compiled


@dataclass(frozen=True)
class PolicyRules:
    exact_terms: tuple[str, ...] = ()
    patterns: tuple[re.Pattern, ...] = ()
    agents: dict[str, str] = field(default_factory=dict)
    _terms_re: re.Pattern | None = None
    allowed_binaries: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: object) -> PolicyRules:
        if not isinstance(data, dict):
            raise PolicyError("policy must be a JSON object")
        terms = data.get("exact_terms", [])
        if not isinstance(terms, list) or len(terms) > MAX_TERMS or any(not isinstance(t, str) or not 2 <= len(t.strip()) <= 80 for t in terms):
            raise PolicyError(f"exact_terms: up to {MAX_TERMS} strings of 2..80 characters")
        raw_patterns = data.get("custom_patterns", [])
        if not isinstance(raw_patterns, list) or len(raw_patterns) > MAX_PATTERNS:
            raise PolicyError(f"custom_patterns: up to {MAX_PATTERNS} entries")
        compiled = []
        for entry in raw_patterns:
            if not isinstance(entry, dict) or not isinstance(entry.get("name"), str):
                raise PolicyError('each custom pattern needs {"name": ..., "pattern": ...}')
            compiled.append(check_pattern(entry.get("pattern")))
        agents = data.get("agents", {})
        if not isinstance(agents, dict) or len(agents) > MAX_AGENTS:
            raise PolicyError("agents must map agent names to modes")
        for name, mode in agents.items():
            if not AGENT_RE.match(name) or mode not in MODES:
                raise PolicyError(f"agent {name!r}: name must be a plain identifier and mode one of {MODES}")
        binaries = data.get("allowed_binaries", [])
        if not isinstance(binaries, list) or len(binaries) > 20 or any(not isinstance(b, str) or not BINARY_RE.match(b) for b in binaries):
            raise PolicyError("allowed_binaries: up to 20 plain executable names")
        unique = tuple(dict.fromkeys(t.strip() for t in terms))
        terms_re = None
        if unique:
            alternatives = "|".join(re.escape(t) for t in sorted(unique, key=len, reverse=True))
            terms_re = re.compile(r"(?<!\w)(?:" + alternatives + r")(?!\w)", re.IGNORECASE)
        return cls(unique, tuple(compiled), {k.lower(): v for k, v in agents.items()}, terms_re, tuple(dict.fromkeys(b.lower() for b in binaries)))

    @classmethod
    def load(cls, path: str | Path) -> PolicyRules:
        target = Path(path)
        if target.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError(f"policy file larger than {MAX_POLICY_BYTES} bytes")
        try:
            return cls.from_dict(json.loads(target.read_text(encoding="utf-8-sig")))
        except json.JSONDecodeError as exc:
            raise PolicyError(f"policy is not valid JSON: {exc}") from exc

    def find(self, text: str) -> list[Detection]:
        found: list[Detection] = []
        if self._terms_re is not None:
            found.extend(Detection("CUSTOM", m.start(), m.end(), m.group(0)) for m in self._terms_re.finditer(text))
        for pattern in self.patterns:
            found.extend(Detection("CUSTOM", m.start(), m.end(), m.group(0)) for m in pattern.finditer(text) if m.end() > m.start())
        return found

    def mode_for(self, agent: str | None, default: str) -> str:
        """Per-agent mode from the X-Veritas-Agent header; unknown or malformed agents get the default."""
        if agent and AGENT_RE.match(agent):
            return self.agents.get(agent.lower(), default)
        return default

    def describe(self) -> dict:
        """Counts only: the terms themselves are as sensitive as what they protect."""
        return {"exact_terms": len(self.exact_terms), "custom_patterns": len(self.patterns), "agents": dict(sorted(self.agents.items())), "allowed_binaries": list(self.allowed_binaries)}
