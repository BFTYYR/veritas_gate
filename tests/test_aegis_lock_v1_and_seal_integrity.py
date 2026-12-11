"""aegis.lock/1 frozen contract, byte-exact seal, and the A4 report seal that now covers the AEGIS status."""
from __future__ import annotations

import copy
import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from veritas_gate.audit import aegis_seal, shadow_report
from veritas_gate.audit.audit_mode import AuditSink, window_summary

ROOT = Path(__file__).resolve().parents[1]
LATER = datetime.now(UTC) + timedelta(minutes=5)
SECRET_NAME = "kurum_gizli_modul_adi.py"


def lock_document(tool_version: str = "1.3.0", verdict: str = "ALLOW") -> dict:
    body = {
        "schema": "aegis.lock/1", "tool_version": tool_version, "subject": "musteri-deposu",
        "files": {SECRET_NAME: {"sha256": "a" * 64, "size": 120, "capabilities": {"net": "high", "fs": "low"}},
                  "yardimci.py": {"sha256": "0123456789abcdef" * 4, "size": 0, "capabilities": {}}},
        "graph": {"capability_levels": {"net": "high", "fs": "low", "exec": None, "env": None, "crypto": None, "proc": None, "dyn": None},
                  "finding_keys": ["A-1", "B-2", "C-3"], "mcp_tools": {"srv/read_file": "1" * 64, "srv/search": "f" * 64}, "verdict": verdict},
    }
    return {**body, "seal": seal_of(body)}


def seal_of(body: dict) -> str:
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def reseal(document: dict) -> dict:
    body = {key: value for key, value in document.items() if key != "seal"}
    return {**body, "seal": seal_of(body)}


def write(path: Path, document: dict) -> Path:
    path.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


@pytest.mark.parametrize("version", ["1.3.0", "1.4.0", "9.9.9-rc.1", "dev"])
def test_any_tool_version_is_verified_because_it_is_inside_the_seal_not_pinned(tmp_path, version):
    result = aegis_seal.inspect_lock(write(tmp_path / "l.json", lock_document(version)))
    assert result["status"] == "VERIFIED" and result["locked_files"] == 2 and result["capability_count"] == 2 and result["verdict"] == "ALLOW"
    assert len(result["seal_short"]) == 12 and set(aegis_seal.verify_lock(tmp_path / "l.json")) == {"status", "locked_files", "capability_count", "seal_short"}


@pytest.mark.parametrize("verdict", aegis_seal.VERDICTS)
def test_all_three_verdicts_are_accepted_and_reported(tmp_path, verdict):
    assert aegis_seal.inspect_lock(write(tmp_path / "l.json", lock_document(verdict=verdict)))["verdict"] == verdict


def test_the_seal_is_exactly_the_canonical_sha256_of_the_document_without_seal():
    document = lock_document()
    body = {key: value for key, value in document.items() if key != "seal"}
    canonical = json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    assert document["seal"] == hashlib.sha256(canonical).hexdigest() and len(document["seal"]) == 64 and document["seal"] == document["seal"].lower()


def test_changing_one_byte_anywhere_is_tampered_without_a_traceback_or_a_file_name(tmp_path):
    raw = write(tmp_path / "gizli_klasor.json", lock_document()).read_bytes()
    for needle in (b"a" * 16, b"1.3.0", b"musteri-deposu", b'"size": 120'):
        index = raw.index(needle)
        broken = bytearray(raw)
        broken[index] = broken[index] ^ 0x01
        (tmp_path / "gizli_klasor.json").write_bytes(bytes(broken))
        result = aegis_seal.inspect_lock(tmp_path / "gizli_klasor.json")
        assert result["status"] == "TAMPERED", needle
        assert SECRET_NAME not in json.dumps(result) and "gizli_klasor" not in json.dumps(result)


@pytest.mark.parametrize("key", sorted(aegis_seal.TOP_KEYS - {"seal"}))
def test_a_missing_top_level_field_is_tampered_even_with_a_valid_reseal(tmp_path, key):
    document = lock_document()
    del document[key]
    assert aegis_seal.inspect_lock(write(tmp_path / "l.json", reseal(document)))["status"] == "TAMPERED"


def mutate(path: str, value: object) -> dict:
    document = copy.deepcopy(lock_document())
    node = document
    *parents, last = path.split("/")
    for part in parents:
        node = node[part]
    if value is KeyError:
        del node[last]
    else:
        node[last] = value
    return reseal(document)


@pytest.mark.parametrize("path,value", [
    ("schema", "aegis.lock/2"), ("extra_field", 1), ("tool_version", ""), ("tool_version", 3), ("subject", ""),
    ("files/yardimci.py", {"sha256": "z" * 64, "size": 0, "capabilities": {}}), (f"files/{SECRET_NAME}/sha256", "A" * 64), (f"files/{SECRET_NAME}/size", -1),
    (f"files/{SECRET_NAME}/size", True), (f"files/{SECRET_NAME}/capabilities", ["net"]), (f"files/{SECRET_NAME}/extra", 1), (f"files/{SECRET_NAME}/size", KeyError),
    ("graph/capability_levels", {"net": "high"}), ("graph/capability_levels", {f"c{i}": None for i in range(8)}), ("graph/finding_keys", ["B-2", "A-1"]),
    ("graph/finding_keys", "A-1"), ("graph/mcp_tools", "read_file"), ("graph/mcp_tools", ["srv/read_file"]), ("graph/mcp_tools", {"srv/t": "A" * 64}), ("graph/mcp_tools", {"": "a" * 64}), ("graph/mcp_tools", {"srv/t": 5}), ("graph/verdict", "PASS"), ("graph/verdict", KeyError), ("graph/extra", 1),
    ("seal", "G" * 64), ("seal", "abc")])
def test_every_contract_violation_is_tampered_with_a_valid_seal_over_the_broken_shape(tmp_path, path, value):
    document = mutate(path, value)
    if path == "seal":
        document["seal"] = value
    assert aegis_seal.inspect_lock(write(tmp_path / "l.json", document))["status"] == "TAMPERED"


def test_not_configured_when_nothing_is_given_and_no_file_is_created(tmp_path):
    ghost = tmp_path / "yok" / "aegis.lock.json"
    for given in (None, ghost):
        assert aegis_seal.inspect_lock(given) == {"status": "NOT_CONFIGURED", "locked_files": 0, "capability_count": 0, "seal_short": "", "verdict": ""}
    assert not ghost.parent.exists()


# ------------------------------------------------------------------------------------------------ A4 seal covers AEGIS
def _summary(tmp_path) -> dict:
    sink = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    sink.observe({"messages": [{"content": "TR330006100519786457841326"}]}, "excel-copilot", "api.openai.com")
    sink.flush()
    sink.close()
    return window_summary(tmp_path / "audit_ledger.db", now=LATER)


def test_without_a_lock_the_seal_is_the_unchanged_v34_seal(tmp_path):
    summary = _summary(tmp_path)
    assert shadow_report.render(summary)[1] == shadow_report.seal_of(summary)


def test_editing_the_aegis_row_changes_the_report_seal(tmp_path):
    summary = _summary(tmp_path)
    good = aegis_seal.inspect_lock(write(tmp_path / "l.json", lock_document()))
    page, seal = shadow_report.render(summary, LATER, good)
    assert seal in page and "Doğrulandı" in page and "AEGIS kilit durumunun" in page and seal != shadow_report.seal_of(summary)
    edits = {"status": {**good, "status": "TAMPERED"}, "locked_files": {**good, "locked_files": good["locked_files"] + 1}, "verdict": {**good, "verdict": "WARN"},
             "seal_short": {**good, "seal_short": "0" * 12}}
    for field, edited in edits.items():
        assert shadow_report.render(summary, LATER, edited)[1] != seal, field
    assert shadow_report.render(summary, LATER, dict(good))[1] == seal  # deterministic
    hand_edited = page.replace("Doğrulandı", "Doğrulandı (elle)")
    assert hand_edited != page and shadow_report.render(summary, LATER, good)[1] == seal  # the page is regenerated from data, never trusted as input


def test_capability_names_and_paths_never_reach_the_report(tmp_path):
    summary = _summary(tmp_path)
    page, _seal = shadow_report.render(summary, LATER, aegis_seal.inspect_lock(write(tmp_path / "l.json", lock_document())))
    assert SECRET_NAME not in page and "musteri-deposu" not in page and "karar ALLOW" in page


def test_startup_script_launches_the_headless_proxy_not_the_tk_panel():
    text = (ROOT / "install_veritas_startup.ps1").read_text(encoding="utf-8")
    assert "$link.Arguments = '\"' + $Launcher + '\" --proxy'" in text
    for forbidden in ("HKLM", "RunAs", "schtasks"):
        assert forbidden not in text
