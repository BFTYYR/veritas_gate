"""v3.8.3: every suppression in .aegis-allow.json is bound to the exact reviewed bytes (LF form), documented, and never a blanket rule ignore."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENTRIES = json.loads((ROOT / ".aegis-allow.json").read_text(encoding="utf-8"))["suppressions"]


def test_every_allowlist_entry_has_the_four_mandatory_fields_and_a_real_reason():
    assert ENTRIES and len({(e["path"], e["rule_id"]) for e in ENTRIES}) == len(ENTRIES)
    for entry in ENTRIES:
        assert set(entry) == {"path", "rule_id", "file_sha256", "reason"}
        assert re.fullmatch(r"[0-9a-f]{64}", entry["file_sha256"]) and len(entry["reason"]) >= 60
        assert not entry["path"].startswith(("/", "..")) and "*" not in entry["path"]  # a file, never a glob or a blanket directory


def test_pinned_sha256_matches_the_lf_form_of_each_file_and_gitattributes_keeps_it_lf():
    attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
    for entry in ENTRIES:
        data = (ROOT / entry["path"]).read_bytes().replace(b"\r\n", b"\n")
        assert hashlib.sha256(data).hexdigest() == entry["file_sha256"], entry["path"]
        assert f"{entry['path']} text eol=lf" in attributes, entry["path"]


def test_the_high_charcode_apply_pattern_is_gone_from_the_cockpit_script():
    source = (ROOT / "veritas_gate" / "web" / "app.js").read_text(encoding="utf-8")
    assert "fromCharCode.apply" not in source and "String.fromCharCode(bytes[i])" in source
