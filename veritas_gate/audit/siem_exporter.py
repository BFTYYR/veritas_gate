"""SOC export of the audit ledger: OCSF 1.9.0 Detection Findings (JSON Lines) and ArcSight CEF.

Only what the ledger holds is exported: timestamps, identifiers, provider names, policy modes, per-kind entity counts and
chain hashes. There is no payload, no file name and no value, so the export itself carries no personal data.
"""
from __future__ import annotations

import json
import re
from datetime import datetime

from veritas_gate.audit.ledger import Ledger

OCSF_VERSION = "1.9.0"
CEF_VERSION = "3.0"  # veri-kaynagi: CEF baslikta cihaz surumu; Veritas-Gate v3 serisi
SEVERITY_NAMES = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
# action -> (OCSF severity_id, CEF severity 0-10, human title)
ACTION_PROFILE: dict[str, tuple[int, int, str]] = {
    "ALLOWED": (1, 0, "Request allowed"),
    "AUDITED": (1, 1, "Request audited"),
    "REDACTED": (2, 3, "Sensitive values redacted before leaving the machine"),
    "CLIPBOARD_MASKED": (2, 3, "Clipboard masked"),
    "CLIPBOARD_UNMASKED": (1, 1, "Clipboard restored"),
    "FILE_MASKED": (2, 3, "File masked"),
    "FILE_UNMASKED": (1, 1, "File restored"),
    "FILE_REJECTED": (3, 5, "File refused by the airlock"),
    "UPSTREAM_ERROR": (3, 4, "Upstream error"),
    "PROVIDER_DENIED": (3, 6, "Shadow-AI provider denied"),
    "QUOTA_EXCEEDED": (3, 6, "Agent quota exceeded"),
    "BLOCKED": (4, 8, "Request blocked (high-risk data or injection)"),
    "TOOL_POISONING": (4, 8, "MCP tool poisoning detected"),
    "EXFIL_BEACON": (4, 8, "Markdown exfiltration beacon neutralised"),
    "MCP_RUG_PULL_DETECTED": (5, 9, "MCP tool definition changed mid-session (rug pull)"),
}
_DEFAULT_PROFILE = (1, 1, "Event")
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")


def _epoch_ms(timestamp: str) -> int:
    parsed = datetime.fromisoformat(timestamp) if _TIMESTAMP.match(timestamp) else None
    if parsed is None:
        return 0
    return (int(parsed.timestamp()) * 1000) + (parsed.microsecond // 1000)


def ocsf_event(row: dict, version: str) -> dict:
    severity_id, _, title = ACTION_PROFILE.get(row["action"], _DEFAULT_PROFILE)
    counts = json.loads(row["entity_counts_json"])
    return {
        "activity_id": 1,
        "activity_name": "Create",
        "category_uid": 2,
        "category_name": "Findings",
        "class_uid": 2004,
        "class_name": "Detection Finding",
        "type_uid": 200401,
        "type_name": "Detection Finding: Create",
        "severity_id": severity_id,
        "severity": SEVERITY_NAMES[severity_id],
        "status_id": 1,
        "status": "New",
        "time": _epoch_ms(row["ts"]),
        "message": f"{row['action']} ({row['provider']})",
        "metadata": {
            "version": OCSF_VERSION,
            "product": {"name": "Veritas-Gate", "vendor_name": "VeritasGate", "version": version},
            "sequence": row["seq"],
        },
        "finding_info": {
            "uid": f"{row['session_id']}-{row['seq']}",
            "title": title,
            "desc": f"action={row['action']} provider={row['provider']} policy_mode={row['policy_mode']}",
            "types": [row["action"]],
        },
        "unmapped": {
            "entry_hash": row["entry_hash"],
            "prev_hash": row["prev_hash"],
            "session_id": row["session_id"],
            "provider": row["provider"],
            "policy_mode": row["policy_mode"],
            "entity_counts": counts,
        },
    }


def to_ocsf(ledger: Ledger, version: str = "3.0.0") -> str:
    """One JSON object per line (JSONL), oldest first."""
    return "".join(json.dumps(ocsf_event(row, version), ensure_ascii=True, separators=(",", ":"), sort_keys=True) + "\n" for row in ledger.rows())


def _cef_header(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def _cef_ext(value: object) -> str:
    return str(value).replace("\\", "\\\\").replace("=", "\\=").replace("\r", "\\n").replace("\n", "\\n")


def cef_line(row: dict) -> str:
    _, cef_severity, title = ACTION_PROFILE.get(row["action"], _DEFAULT_PROFILE)
    counts = json.loads(row["entity_counts_json"])
    extension = " ".join((
        f"rt={_epoch_ms(row['ts'])}",
        f"externalId={_cef_ext(row['entry_hash'])}",
        f"cn1Label=sequence cn1={int(row['seq'])}",
        f"cs1Label=provider cs1={_cef_ext(row['provider'])}",
        f"cs2Label=policyMode cs2={_cef_ext(row['policy_mode'])}",
        f"cs3Label=entityCounts cs3={_cef_ext(json.dumps(counts, sort_keys=True, separators=(',', ':')))}",
        f"cs4Label=sessionId cs4={_cef_ext(row['session_id'])}",
        f"act={_cef_ext(row['action'])}",
    ))
    return f"CEF:0|VeritasGate|VeritasGate|{CEF_VERSION}|{_cef_header(row['action'])}|{_cef_header(title)}|{cef_severity}|{extension}"


def to_cef(ledger: Ledger) -> str:
    return "".join(cef_line(row) + "\n" for row in ledger.rows())


def export(ledger: Ledger, fmt: str, version: str = "3.0.0") -> tuple[str, str]:
    """(text, content type) for format "ocsf" or "cef"."""
    if fmt == "ocsf":
        return to_ocsf(ledger, version), "application/x-ndjson; charset=utf-8"
    if fmt == "cef":
        return to_cef(ledger), "text/plain; charset=utf-8"
    raise ValueError("format must be ocsf or cef")
