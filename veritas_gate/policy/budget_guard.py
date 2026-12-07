"""Shadow-AI guard: which LLM providers may be reached, and how much one agent may use per hour.

Both limits come from `veritas_policy.json`:

    {"allowed_upstream_hosts": ["api.openai.com"],
     "agent_quotas": {"support-bot": {"max_requests_per_hour": 120, "max_payload_bytes": 200000}, "*": {"max_requests_per_hour": 600}}}

The hourly window is the integer `epoch_seconds // 3600` (a fixed clock hour, not a sliding estimate), so the same
sequence of requests always gives the same answer. Everything is integers; there is no rate arithmetic with floats.
"""
from __future__ import annotations

import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from urllib.parse import urlsplit

from veritas_gate.policy.rules import AGENT_RE, PolicyRules

WINDOW_SECONDS = 3600


@dataclass(frozen=True)
class QuotaVerdict:
    allowed: bool
    reason: str = ""  # "requests" | "payload" when refused
    used: int = 0
    limit: int = 0


def provider_host_allowed(rules: PolicyRules | None, upstream_url: str) -> bool:
    """An empty or missing allow-list means "no restriction"; otherwise the upstream host must be listed (exact, case-insensitive)."""
    if rules is None or not rules.allowed_upstream_hosts:
        return True
    return (urlsplit(upstream_url).hostname or "").lower() in rules.allowed_upstream_hosts


def quota_for(rules: PolicyRules | None, agent: str | None) -> dict[str, int] | None:
    if rules is None or not rules.agent_quotas:
        return None
    if agent and AGENT_RE.match(agent) and agent.lower() in rules.agent_quotas:
        return rules.agent_quotas[agent.lower()]
    return rules.agent_quotas.get("*")


class QuotaTracker:
    """Per-agent request counter in fixed hourly windows. `clock` returns whole seconds and can be replaced in tests."""

    def __init__(self, clock: Callable[[], int] | None = None) -> None:
        self._clock = clock or (lambda: int(time.time()))
        self._lock = threading.Lock()
        self._counts: dict[tuple[str, int], int] = {}

    def check(self, rules: PolicyRules | None, agent: str | None, payload_bytes: int) -> QuotaVerdict:
        limits = quota_for(rules, agent)
        if limits is None:
            return QuotaVerdict(True)
        max_payload = limits.get("max_payload_bytes")
        if max_payload is not None and payload_bytes > max_payload:
            return QuotaVerdict(False, "payload", payload_bytes, max_payload)
        max_requests = limits.get("max_requests_per_hour")
        if max_requests is None:
            return QuotaVerdict(True)
        window = self._clock() // WINDOW_SECONDS
        key = ((agent or "*").lower(), window)
        with self._lock:
            self._counts = {k: v for k, v in self._counts.items() if k[1] == window}  # older windows are over
            used = self._counts.get(key, 0)
            if used >= max_requests:
                return QuotaVerdict(False, "requests", used, max_requests)
            self._counts[key] = used + 1
        return QuotaVerdict(True, "", used + 1, max_requests)
