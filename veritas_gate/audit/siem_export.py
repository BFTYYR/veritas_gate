"""SIEM / SOC export of the passive-audit database (`audit_ledger.db`): ArcSight CEF and ECS-compatible JSON Lines.

The database holds only a timestamp, an app label, a host label, an entity type, a count, an 8-hex fingerprint and a severity, so an
export can carry no raw value. Order is the insertion order, so the same database always yields the same bytes. Every text field is
escaped for its format, so a hand-edited row cannot add a CEF field, close the header early or start a second event line.
"""
from __future__ import annotations

import json
import re
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from veritas_gate import __version__

VENDOR, PRODUCT = "VeritasGate", "ShadowAIDLP"
CEF_VERSION = "3.6"  # veri-kaynagi: CEF baslik surumu v3.6 serisi
ECS_VERSION = "8.11.0"
FORMATS = ("cef", "jsonl")
VERDICT = "AUDITED"  # the passive ledger only records what was observed; nothing was blocked or changed
CEF_SEVERITY = {"critical": 10, "high": 8, "medium": 5, "low": 3}
ECS_SEVERITY = {"critical": 90, "high": 70, "medium": 50, "low": 25}
_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_QUERY = "SELECT ts_utc, app_name, target_host, entity_type, count, fingerprint_8, severity FROM audit_events ORDER BY id"


class SiemExportError(ValueError):
    """The database cannot be read or the request is invalid; nothing was written."""


def read_events(db_path: Path | str, profile: str = "default") -> list[dict]:
    path = Path(db_path)
    if not path.is_file():
        raise SiemExportError(f"no audit database at {path.name}")
    try:
        with closing(sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)) as conn:
            rows = conn.execute(_QUERY).fetchall()
    except sqlite3.Error as exc:
        raise SiemExportError("the audit database could not be read") from exc
    return [{"ts_utc": str(ts), "app": str(app), "host": str(host), "entity_type": str(kind), "count": int(count), "fingerprint_8": str(fp),
             "severity": str(sev), "profile": profile, "verdict": VERDICT} for ts, app, host, kind, count, fp, sev in rows]


def _epoch_ms(timestamp: str) -> int:
    return int(datetime.fromisoformat(timestamp).timestamp()) * 1000 if _TIMESTAMP.match(timestamp) else 0


def _clean(value: object) -> str:
    return _CONTROL.sub("", str(value))


def cef_header(value: object) -> str:
    """Header field: `\\` and `|` escaped, line breaks flattened to a space (a header may never span lines)."""
    return _clean(value).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def cef_ext(value: object) -> str:
    """Extension value: `\\`, `=` and `|` escaped, line breaks written as the two characters \\n (a value can neither add a key nor a line)."""
    return _clean(value).replace("\\", "\\\\").replace("=", "\\=").replace("|", "\\|").replace("\r\n", "\\n").replace("\r", "\\n").replace("\n", "\\n")


def cef_line(event: dict) -> str:
    severity = CEF_SEVERITY.get(event["severity"], 3)
    extension = " ".join((
        f"rt={_epoch_ms(event['ts_utc'])}",
        f"app={cef_ext(event['app'])}",
        f"dhost={cef_ext(event['host'])}",
        f"cnt={int(event['count'])}",
        f"cs1Label=entityType cs1={cef_ext(event['entity_type'])}",
        f"cs2Label=fingerprint8 cs2={cef_ext(event['fingerprint_8'])}",
        f"cs3Label=severity cs3={cef_ext(event['severity'])}",
        f"cs4Label=profile cs4={cef_ext(event['profile'])}",
        f"cs5Label=verdict cs5={cef_ext(event['verdict'])}",
    ))
    name = f"Sensitive value sent towards an AI service ({_clean(event['entity_type'])})"
    return f"CEF:0|{VENDOR}|{PRODUCT}|{CEF_VERSION}|{cef_header(event['entity_type'])}|{cef_header(name)}|{severity}|{extension}"


def ecs_event(event: dict) -> dict:
    return {
        "@timestamp": _clean(event["ts_utc"]),
        "ecs": {"version": ECS_VERSION},
        "event": {"kind": "alert", "category": ["intrusion_detection"], "type": ["info"], "action": "shadow-ai-exposure", "dataset": "veritas_gate.audit",
                  "module": "veritas_gate", "code": _clean(event["entity_type"]), "severity": ECS_SEVERITY.get(event["severity"], 25)},
        "destination": {"domain": _clean(event["host"])},
        "service": {"name": _clean(event["app"])},
        "observer": {"vendor": VENDOR, "product": PRODUCT, "version": __version__},
        "labels": {"profile": _clean(event["profile"]), "verdict": _clean(event["verdict"]), "severity": _clean(event["severity"]), "fingerprint_8": _clean(event["fingerprint_8"])},
        "veritas_gate": {"entity_type": _clean(event["entity_type"]), "count": int(event["count"])},
    }


def render(events: list[dict], fmt: str) -> str:
    if fmt == "cef":
        return "".join(cef_line(event) + "\n" for event in events)
    if fmt == "jsonl":
        return "".join(json.dumps(ecs_event(event), ensure_ascii=True, sort_keys=True, separators=(",", ":")) + "\n" for event in events)
    raise SiemExportError(f"format must be one of: {', '.join(FORMATS)}")


def export(db_path: Path | str, fmt: str, profile: str = "default") -> str:
    if fmt not in FORMATS:
        raise SiemExportError(f"format must be one of: {', '.join(FORMATS)}")
    return render(read_events(db_path, profile), fmt)
