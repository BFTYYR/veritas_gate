"""File airlock: every format round-trips, hostile archives are refused, the ledger never sees a value."""
from __future__ import annotations

import base64
import csv
import io
import json
import subprocess
import sys
import zipfile
from pathlib import Path
from xml.etree import ElementTree

import pytest

from tests.conftest import PROMPT, SECRETS
from veritas_gate.airlock.file_airlock import (
    MAX_INPUT_BYTES,
    AirlockError,
    sanitize_file_bytes,
    unmask_file_bytes,
)
from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.tokenizer import SessionVault

ROOT = Path(__file__).resolve().parents[1]
RAW = tuple(SECRETS.values())
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"


def _leaks(blob: bytes, ignore: tuple[str, ...] = ()) -> list[str]:
    return [value for value in RAW if value not in ignore and value.encode("utf-8") in blob]


def _entries(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {info.filename: archive.read(info.filename) for info in archive.infolist()}


def _zip(entries: dict[str, bytes]) -> bytes:
    sink = io.BytesIO()
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return sink.getvalue()


def _docx(body_text: str = PROMPT) -> bytes:
    def para(text: str) -> str:
        return f"<w:p><w:r><w:t xml:space=\"preserve\">{text.replace('&', '&amp;')}</w:t></w:r></w:p>"

    declaration = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    return _zip({
        "[Content_Types].xml": b'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="xml" ContentType="application/xml"/></Types>',
        "_rels/.rels": b'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"/>',
        "word/document.xml": f'{declaration}<w:document xmlns:w="{W}"><w:body>{para("Report")}{para(body_text)}{para("tom & jerry")}</w:body></w:document>'.encode(),
        "word/header1.xml": f'{declaration}<w:hdr xmlns:w="{W}">{para("Header " + SECRETS["email"])}</w:hdr>'.encode(),
        "word/footer1.xml": f'{declaration}<w:ftr xmlns:w="{W}">{para("Footer " + SECRETS["iban"])}</w:ftr>'.encode(),
    })


def _xlsx() -> bytes:
    ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    declaration = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    return _zip({
        "[Content_Types].xml": b'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>',
        "xl/workbook.xml": f'{declaration}<workbook xmlns="{ns}"><sheets><sheet name="S" sheetId="1"/></sheets></workbook>'.encode(),
        "xl/sharedStrings.xml": f'{declaration}<sst xmlns="{ns}" count="2" uniqueCount="2"><si><t>Name</t></si><si><t>{SECRETS["email"]}</t></si></sst>'.encode(),
        "xl/worksheets/sheet1.xml": (f'{declaration}<worksheet xmlns="{ns}"><sheetData><row r="1"><c r="A1" t="s"><v>0</v></c><c r="B1"><v>10000000146</v></c>'
                                     f'<c r="C1" t="inlineStr"><is><t>{SECRETS["phone"]}</t></is></c></row></sheetData></worksheet>').encode(),
    })


# ---- plain text family ------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["note.txt", "readme.md", "server.log"])
def test_text_round_trip_is_byte_exact_and_masks_everything(name):
    original = ("\ufeff" + PROMPT + "\r\nsecond line\n").encode("utf-8")
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, name, vault)
    assert not _leaks(masked.data) and masked.entity_counts and masked.session_id == vault.session_id
    assert masked.data.startswith("\ufeff".encode())
    assert unmask_file_bytes(masked.data, name, vault).data == original


def test_csv_keeps_its_rows_and_round_trips():
    rows = [["name", "iban", "note"], ["Ayşe", SECRETS["iban"], 'says "hi", ok'], ["Mehmet", SECRETS["email"], "multi\nline"]]
    sink = io.StringIO(newline="")
    csv.writer(sink).writerows(rows)
    original = sink.getvalue().encode("utf-8")
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, "people.csv", vault)
    parsed = list(csv.reader(io.StringIO(masked.data.decode("utf-8"), newline="")))
    assert len(parsed) == 3 and all(len(r) == 3 for r in parsed) and not _leaks(masked.data)
    assert unmask_file_bytes(masked.data, "people.csv", vault).data == original


def test_json_stays_valid_keys_and_numbers_are_untouched_and_round_trips():
    document = {"owner": {"email": SECRETS["email"], "tags": ["a", SECRETS["phone"]]}, "count": 3, "quote": 'he said "x"', "ünicode": "ç", "ok": True}
    original = json.dumps(document, indent=2, ensure_ascii=False).encode("utf-8")
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, "data.json", vault)
    parsed = json.loads(masked.data)
    assert parsed["count"] == 3 and parsed["ok"] is True and "owner" in parsed and not _leaks(masked.data)
    assert unmask_file_bytes(masked.data, "data.json", vault).data == original


def test_xml_attributes_cdata_and_entities_survive():
    original = (f'<?xml version="1.0" encoding="UTF-8"?>\n<cfg owner="{SECRETS["email"]}"><a>x &amp; y {SECRETS["iban"]}</a><b><![CDATA[{SECRETS["phone"]}]]></b></cfg>').encode()
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, "cfg.xml", vault)
    root = ElementTree.fromstring(masked.data)
    assert not _leaks(masked.data) and root.tag == "cfg" and "x & y" in (root.find("a").text or "")
    assert unmask_file_bytes(masked.data, "cfg.xml", vault).data == original


# ---- office containers ------------------------------------------------------------------------------------
def test_docx_round_trip_restores_every_entry_and_masks_header_and_footer():
    original = _docx()
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, "report.docx", vault)
    entries = _entries(masked.data)
    assert set(entries) == set(_entries(original))
    for name, payload in entries.items():
        assert not _leaks(payload), name
        if name.endswith(".xml") or name.endswith(".rels"):
            ElementTree.fromstring(payload)
    assert b"tom &amp; jerry" in entries["word/document.xml"]
    restored = unmask_file_bytes(masked.data, "report.docx", vault)
    assert _entries(restored.data) == _entries(original)
    assert masked.entity_counts.get("EMAIL") == 2 and masked.entity_counts.get("IBAN", 0) >= 2


def test_xlsx_masks_strings_and_valid_identifier_cells_and_round_trips():
    original = _xlsx()
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, "sheet.xlsx", vault)
    entries = _entries(masked.data)
    assert b"10000000146" not in entries["xl/worksheets/sheet1.xml"]  # a numeric cell holding a valid TCKN is converted since v3.1 (see the deep Office tests)
    assert SECRETS["email"].encode() not in entries["xl/sharedStrings.xml"] and SECRETS["phone"].encode() not in entries["xl/worksheets/sheet1.xml"]
    for payload in entries.values():
        ElementTree.fromstring(payload)
    assert _entries(unmask_file_bytes(masked.data, "sheet.xlsx", vault).data) == _entries(original)


# ---- hostile input ----------------------------------------------------------------------------------------
def _refused(data: bytes, name: str) -> str:
    with pytest.raises(AirlockError) as refused:
        sanitize_file_bytes(data, name)
    return refused.value.code


def test_zip_with_too_many_entries_is_a_zip_bomb():
    assert _refused(_zip({f"f{i}.txt": b"x" for i in range(201)}), "bomb.docx") == "ZIP_BOMB_REJECTED"


def test_small_zip_that_unzips_past_ten_megabytes_is_a_zip_bomb():
    bomb = _zip({"word/document.xml": b"0" * (11 * 1024 * 1024)})
    assert len(bomb) < 100_000
    assert _refused(bomb, "bomb.docx") == "ZIP_BOMB_REJECTED"


@pytest.mark.parametrize("member", ["../evil.xml", "word/../../evil.xml", "/etc/evil.xml", "C:/evil.xml"])
def test_zip_path_traversal_is_rejected(member):
    assert _refused(_zip({"word/document.xml": b"<a/>", member: b"<a/>"}), "t.docx") == "PATH_TRAVERSAL_REJECTED"


def test_xxe_entity_declaration_is_rejected_in_docx_and_plain_xml():
    evil = b'<?xml version="1.0"?><!DOCTYPE d [<!ENTITY x "boom">]><w:document xmlns:w="' + W.encode() + b'"><w:t>&x;</w:t></w:document>'
    assert _refused(_zip({"word/document.xml": evil}), "x.docx") == "XXE_REJECTED"
    assert _refused(evil, "x.xml") == "XXE_REJECTED"
    assert _refused(_zip({"word/document.xml": f'<w:document xmlns:w="{W}"><w:t>hi</w:t></w:document>'.encode(), "customXml/item1.xml": evil}), "x.docx") == "XXE_REJECTED"


def test_oversized_unsupported_and_foreign_files_are_refused():
    assert _refused(b"a" * (MAX_INPUT_BYTES + 1), "big.txt") == "FILE_TOO_LARGE"
    assert _refused(b"MZ", "tool.exe") == "UNSUPPORTED_FORMAT"
    assert _refused(b"not a zip", "x.docx") == "INVALID_FORMAT"
    assert _refused(_zip({"readme.txt": b"hi"}), "x.xlsx") == "INVALID_FORMAT"
    assert _refused(b"\xff\xfeh\x00i\x00", "utf16.txt") == "ENCODING_REJECTED"


# ---- ledger -----------------------------------------------------------------------------------------------
def _db_blob(db: Path) -> bytes:
    return b"".join(path.read_bytes() for path in db.parent.glob(db.name + "*") if path.is_file())


def test_http_airlock_round_trip_and_ledger_without_raw_values(make_proxy, tmp_path):
    proxy = make_proxy()
    payload = {"filename": "note.txt", "content_base64": base64.b64encode(PROMPT.encode()).decode()}
    status, _, body = proxy.request("POST", "/api/sanitize-file", payload)
    answer = json.loads(body)
    masked = base64.b64decode(answer["content_base64"])
    assert status == 200 and not _leaks(masked) and answer["entity_counts"] and answer["session_id"]
    status, _, body = proxy.request("POST", "/api/unmask-file", {"filename": "note.txt", "content_base64": answer["content_base64"], "session_id": answer["session_id"]})
    assert status == 200 and base64.b64decode(json.loads(body)["content_base64"]) == PROMPT.encode()
    rows = Ledger(proxy.config.ledger_path).rows()
    assert [r["action"] for r in rows] == ["FILE_MASKED", "FILE_UNMASKED"] and rows[0]["provider"] == "file_txt"
    assert not _leaks(_db_blob(Path(proxy.config.ledger_path))) and Ledger(proxy.config.ledger_path).verify_chain().ok


def test_http_docx_airlock_and_hostile_uploads_get_clean_status_codes(make_proxy):
    proxy = make_proxy()
    ok, _, body = proxy.request("POST", "/api/sanitize-file", {"filename": "r.docx", "content_base64": base64.b64encode(_docx()).decode()})
    assert ok == 200 and not any(_leaks(p) for p in _entries(base64.b64decode(json.loads(body)["content_base64"])).values())
    evil = b'<!DOCTYPE d [<!ENTITY x "y">]><w:document xmlns:w="' + W.encode() + b'"/>'
    for name, data, expected in (("x.docx", _zip({"word/document.xml": evil}), 422), ("x.exe", b"MZ", 415)):
        status, _, answer = proxy.request("POST", "/api/sanitize-file", {"filename": name, "content_base64": base64.b64encode(data).decode()})
        assert status == expected and "error" in json.loads(answer)
    assert "FILE_REJECTED" in [r["action"] for r in Ledger(proxy.config.ledger_path).rows()]
    status, _, _ = proxy.request("POST", "/api/sanitize-file", {"filename": "n.txt", "content_base64": "!!not base64!!"})
    assert status == 400
    status, _, _ = proxy.request("POST", "/api/unmask-file", {"filename": "n.txt", "content_base64": "aGk=", "session_id": "nosuchsession"})
    assert status == 404


def test_http_oversized_requests_get_a_clean_413_without_a_connection_reset(make_proxy):
    proxy = make_proxy()
    huge_body = {"filename": "big.txt", "content_base64": "A" * 7_600_000}  # larger than the request cap: drained, then 413
    status, _, answer = proxy.request("POST", "/api/sanitize-file", huge_body)
    assert status == 413 and json.loads(answer)["error"]["type"] == "FILE_TOO_LARGE"
    big_file = {"filename": "big.txt", "content_base64": base64.b64encode(b"a" * (MAX_INPUT_BYTES + 1)).decode()}  # fits the request cap, exceeds the file cap
    status, _, answer = proxy.request("POST", "/api/sanitize-file", big_file)
    assert status == 413 and json.loads(answer)["error"]["type"] == "FILE_TOO_LARGE"
    assert proxy.request("GET", "/api/health")[0] == 200


# ---- CLI --------------------------------------------------------------------------------------------------
def _cli(tmp_path: Path, *args: str) -> subprocess.CompletedProcess:
    command = [sys.executable, "-B", "-m", "veritas_gate", "--ledger", str(tmp_path / "ledger.db"), *args]
    return subprocess.run(command, cwd=ROOT, capture_output=True, timeout=60, check=False)


@pytest.mark.parametrize("name,builder", [("memo.txt", PROMPT.encode), ("memo.docx", _docx), ("memo.xlsx", _xlsx)])
def test_cli_sanitize_then_unmask_file_restores_the_original(tmp_path, name, builder):
    source, masked, restored, vaults = tmp_path / name, tmp_path / ("masked_" + name), tmp_path / ("restored_" + name), tmp_path / "vaults"
    source.write_bytes(builder())
    done = _cli(tmp_path, "sanitize-file", str(source), "--out", str(masked), "--vault-dir", str(vaults))
    assert done.returncode == 0, done.stderr.decode()
    summary = json.loads(done.stdout)
    assert summary["entity_counts"] and not _leaks(masked.read_bytes() if name.endswith(".txt") else b"".join(_entries(masked.read_bytes()).values()), ())
    back = _cli(tmp_path, "unmask-file", str(masked), "--out", str(restored), "--session", summary["session_id"], "--vault-dir", str(vaults))
    assert back.returncode == 0, back.stderr.decode()
    if name.endswith(".txt"):
        assert restored.read_bytes() == source.read_bytes()
    else:
        assert _entries(restored.read_bytes()) == _entries(source.read_bytes())
    assert not list(vaults.glob("*.json"))  # the vault (it holds the real values) is deleted after use
    assert not _leaks(_db_blob(tmp_path / "ledger.db"))


def test_cli_refuses_hostile_files_and_unknown_sessions(tmp_path):
    bomb = tmp_path / "bomb.docx"
    bomb.write_bytes(_zip({f"f{i}.txt": b"x" for i in range(201)}))
    refused = _cli(tmp_path, "sanitize-file", str(bomb), "--out", str(tmp_path / "o.docx"), "--vault-dir", str(tmp_path / "v"))
    assert refused.returncode == 1 and b"ZIP_BOMB_REJECTED" in refused.stderr and not (tmp_path / "o.docx").exists()
    unknown = _cli(tmp_path, "unmask-file", str(bomb), "--out", str(tmp_path / "o2.docx"), "--session", "deadbeef", "--vault-dir", str(tmp_path / "v"))
    assert unknown.returncode == 1 and b"UNKNOWN_SESSION" in unknown.stderr
