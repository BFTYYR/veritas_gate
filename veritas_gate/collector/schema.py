"""The only packet shape the collector accepts, and the raw-PII gate in front of it.

A batch is {"events": [event, ...]} with at most 500 events; an event has exactly the fields below. Anything else (an extra key at any level,
a value that contains a raw TCKN, IBAN, card, e-mail, key, token or private key) is refused with RAW_PII_REJECTED before a single row is
written, and nothing of the offending value is echoed or logged. Malformed but harmless values are SCHEMA_INVALID.
"""
from __future__ import annotations

import re

from veritas_gate.audit.aegis_seal import STATUSES as AEGIS_STATUSES
from veritas_gate.audit.audit_mode import SEVERITY_ORDER
from veritas_gate.engine.detectors import ALL_KINDS
from veritas_gate.engine.tokenizer import scan_text
from veritas_gate.policy.profiles import PROFILE_NAMES

FIELDS = ("endpoint_id", "department", "profile", "app_name", "target_host", "entity_type", "count", "fingerprint_8", "severity", "ts_utc", "aegis_status")
MAX_EVENTS = 500
MAX_COUNT = 1_000_000
_NAME = re.compile(r"^[A-Za-z0-9._-]{1,40}$")
_HOST = re.compile(r"^[a-z0-9.-]{1,80}$")
_FINGERPRINT = re.compile(r"^[0-9a-f]{8}$")
_STAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_UNSCANNED = {"count", "fingerprint_8", "ts_utc"}  # strictly formatted below; scanning digits-only fields would only invent false positives
ENTITY_TYPES = frozenset(ALL_KINDS)
SEVERITIES = frozenset(SEVERITY_ORDER)
PROFILES = frozenset(PROFILE_NAMES)


class Rejected(ValueError):
    """A refused packet. `code` is a fixed word and the message never contains a value from the packet."""

    def __init__(self, code: str, status: int = 400) -> None:
        super().__init__(code)
        self.code, self.status = code, status


def _strings(value: object, skip: set[str] | None = None):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _strings(key)
            if not (skip and key in skip):
                yield from _strings(item, skip)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item, skip)


def contains_raw_pii(value: object, skip: set[str] | None = None) -> bool:
    return any(scan_text(text, None, enterprise_kinds=False).counts for text in _strings(value, skip))


def validate_batch(document: object) -> list[tuple]:
    """Rows (in FIELDS order) for a good batch; `Rejected` for anything else."""
    if not isinstance(document, dict):
        raise Rejected("SCHEMA_INVALID")
    if set(document) != {"events"}:
        raise Rejected("RAW_PII_REJECTED")  # a free-text key outside the schema
    events = document["events"]
    if not isinstance(events, list) or not 1 <= len(events) <= MAX_EVENTS:
        raise Rejected("SCHEMA_INVALID")
    if any(not isinstance(event, dict) for event in events):
        raise Rejected("SCHEMA_INVALID")
    if any(set(event) - set(FIELDS) for event in events):
        raise Rejected("RAW_PII_REJECTED")
    if contains_raw_pii(events, _UNSCANNED):
        raise Rejected("RAW_PII_REJECTED")
    rows = []
    for event in events:
        if set(event) != set(FIELDS):
            raise Rejected("SCHEMA_INVALID")
        count = event["count"]
        checks = (
            all(isinstance(event[name], str) and _NAME.match(event[name]) for name in ("endpoint_id", "department", "app_name")),
            isinstance(event["target_host"], str) and _HOST.match(event["target_host"]),
            event["profile"] in PROFILES and event["entity_type"] in ENTITY_TYPES and event["severity"] in SEVERITIES and event["aegis_status"] in AEGIS_STATUSES,
            isinstance(count, int) and not isinstance(count, bool) and 1 <= count <= MAX_COUNT,
            isinstance(event["fingerprint_8"], str) and _FINGERPRINT.match(event["fingerprint_8"]),
            isinstance(event["ts_utc"], str) and _STAMP.match(event["ts_utc"]),
        )
        if not all(checks):
            raise Rejected("SCHEMA_INVALID")
        rows.append(tuple(event[name] for name in FIELDS))
    return rows
