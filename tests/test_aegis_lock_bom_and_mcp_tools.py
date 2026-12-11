"""aegis.lock/1: a Windows PowerShell UTF-8 BOM (and CRLF) must not turn a valid lock into TAMPERED; mcp_tools is a dict, never a list."""
from __future__ import annotations

import json
from pathlib import Path

from tests.test_aegis_lock_v1_and_seal_integrity import lock_document, reseal
from veritas_gate.audit import aegis_seal


def _bytes(document: dict, bom: bool, crlf: bool) -> bytes:
    text = json.dumps(document, indent=2, ensure_ascii=False)
    text = text.replace("\n", "\r\n") if crlf else text
    return (b"\xef\xbb\xbf" if bom else b"") + text.encode("utf-8")


def test_bom_and_crlf_do_not_break_a_validly_sealed_lock(tmp_path: Path):
    for bom in (False, True):
        for crlf in (False, True):
            path = tmp_path / f"l_{bom}_{crlf}.json"
            path.write_bytes(_bytes(lock_document(), bom, crlf))
            assert aegis_seal.inspect_lock(path)["status"] == "VERIFIED", (bom, crlf)


def test_a_bom_file_with_a_list_mcp_tools_or_a_changed_byte_is_still_tampered(tmp_path: Path):
    document = lock_document()
    document["graph"]["mcp_tools"] = ["srv/read_file"]
    path = tmp_path / "list.json"
    path.write_bytes(_bytes(reseal(document), True, True))
    assert aegis_seal.inspect_lock(path)["status"] == "TAMPERED"
    changed = tmp_path / "changed.json"
    raw = bytearray(_bytes(lock_document(), True, True))
    raw[raw.index(b"musteri-deposu")] ^= 0x01
    changed.write_bytes(bytes(raw))
    assert aegis_seal.inspect_lock(changed)["status"] == "TAMPERED"


def test_an_empty_dict_and_a_real_tool_map_are_both_verified(tmp_path: Path):
    for tools in ({}, {"srv/tool": "a" * 64, "other/x": "0" * 64}):
        document = lock_document()
        document["graph"]["mcp_tools"] = tools
        path = tmp_path / "ok.json"
        path.write_bytes(_bytes(reseal(document), True, False))
        assert aegis_seal.inspect_lock(path)["status"] == "VERIFIED"
