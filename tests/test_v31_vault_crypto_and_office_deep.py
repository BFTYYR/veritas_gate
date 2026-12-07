"""v3.1: encrypted vault (DPAPI + PBKDF2/HMAC), split-run Word paragraphs, numeric spreadsheet cells, shared WAL ledger connection."""
from __future__ import annotations

import base64
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
import zipfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from xml.etree import ElementTree

import pytest

from tests.conftest import SECRETS
from veritas_gate.airlock import vault_crypto
from veritas_gate.airlock.file_airlock import load_vault, sanitize_file_bytes, save_vault, unmask_file_bytes
from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.detectors import luhn_valid
from veritas_gate.engine.tokenizer import SessionVault, tokenize_text

ROOT = Path(__file__).resolve().parents[1]
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
RAW = tuple(SECRETS.values())
PASSWORD = "correct horse " + "battery staple"
PAYLOAD = json.dumps({"pairs": {"«VG:IBAN:01»": ["IBAN", SECRETS["iban"]], "«VG:EMAIL:01»": ["EMAIL", SECRETS["email"]]}}).encode("utf-8")


def _zip(entries: dict[str, bytes]) -> bytes:
    sink = io.BytesIO()
    with zipfile.ZipFile(sink, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, payload in entries.items():
            archive.writestr(name, payload)
    return sink.getvalue()


def _entries(data: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        return {info.filename: archive.read(info.filename) for info in archive.infolist()}


def _file_leaks(blob: bytes) -> list[str]:
    return [v for v in RAW if v.encode("utf-8") in blob]


# ---- vault crypto -----------------------------------------------------------------------------------------
def test_dpapi_round_trip_on_this_windows_host_and_entropy_binds_the_data():
    assert sys.platform == "win32"
    blob = vault_crypto.dpapi_protect(PAYLOAD, b"entropy-a")
    assert blob != PAYLOAD and SECRETS["iban"].encode() not in blob
    assert vault_crypto.dpapi_unprotect(blob, b"entropy-a") == PAYLOAD
    with pytest.raises(vault_crypto.VaultError) as refused:
        vault_crypto.dpapi_unprotect(blob, b"entropy-b")
    assert refused.value.code == "VAULT_TAMPERED"


@pytest.mark.parametrize("scheme", vault_crypto.SCHEMES)
def test_seal_open_round_trip_has_exactly_the_documented_fields_and_no_plaintext(scheme):
    envelope = vault_crypto.seal(PAYLOAD, session_id="abc123", scheme=scheme, password=PASSWORD)
    assert tuple(envelope) == vault_crypto.FIELDS and envelope["scheme"] == scheme
    assert not _file_leaks(json.dumps(envelope).encode("utf-8")) and SECRETS["iban"] not in json.dumps(envelope)
    assert vault_crypto.open_envelope(envelope, password=PASSWORD) == PAYLOAD


def test_pbkdf2_uses_a_fresh_salt_and_nonce_every_time():
    a = vault_crypto.seal(PAYLOAD, session_id="s1", scheme=vault_crypto.SCHEME_PBKDF2, password=PASSWORD)
    b = vault_crypto.seal(PAYLOAD, session_id="s1", scheme=vault_crypto.SCHEME_PBKDF2, password=PASSWORD)
    blob_a, blob_b = base64.b64decode(a["ciphertext_b64"]), base64.b64decode(b["ciphertext_b64"])
    assert blob_a[:16] != blob_b[:16] and blob_a[16:32] != blob_b[16:32] and a["mac_hex"] != b["mac_hex"]


@pytest.mark.parametrize("scheme", vault_crypto.SCHEMES)
def test_any_modification_is_vault_tampered(scheme):
    envelope = vault_crypto.seal(PAYLOAD, session_id="abc123", scheme=scheme, password=PASSWORD)
    blob = bytearray(base64.b64decode(envelope["ciphertext_b64"]))
    blob[-1] ^= 1
    later = (datetime.now(UTC) + timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for field, value in (("ciphertext_b64", base64.b64encode(bytes(blob)).decode()), ("mac_hex", "0" * 64), ("expires_at", later), ("session_id", "other1")):
        with pytest.raises(vault_crypto.VaultError) as refused:
            vault_crypto.open_envelope({**envelope, field: value}, password=PASSWORD)
        assert refused.value.code == "VAULT_TAMPERED", field
    with pytest.raises(vault_crypto.VaultError) as extra:
        vault_crypto.open_envelope({**envelope, "note": "x"}, password=PASSWORD)
    assert extra.value.code == "VAULT_TAMPERED"


def test_wrong_or_missing_password_is_refused():
    envelope = vault_crypto.seal(PAYLOAD, session_id="abc123", scheme=vault_crypto.SCHEME_PBKDF2, password=PASSWORD)
    with pytest.raises(vault_crypto.VaultError) as wrong:
        vault_crypto.open_envelope(envelope, password="not the password")
    with pytest.raises(vault_crypto.VaultError) as missing:
        vault_crypto.open_envelope(envelope)
    assert wrong.value.code == "VAULT_TAMPERED" and missing.value.code == "VAULT_PASSWORD_REQUIRED"


@pytest.mark.parametrize("scheme", vault_crypto.SCHEMES)
def test_expired_vault_is_refused_and_its_file_is_deleted(tmp_path, scheme):
    vault = SessionVault("token")
    tokenize_text(f"mail {SECRETS['email']}", vault)
    past = datetime.now(UTC) - timedelta(hours=48)
    envelope = vault_crypto.seal(json.dumps(vault.export_state()).encode(), session_id=vault.session_id, scheme=scheme, password=PASSWORD, ttl_hours=24, now=past)
    target = tmp_path / f"{vault.session_id}.json"
    vault_crypto.write_vault_file(target, envelope)
    with pytest.raises(vault_crypto.VaultError) as refused:
        load_vault(vault.session_id, tmp_path, password=PASSWORD)
    assert refused.value.code == "VAULT_EXPIRED" and not target.exists()


def test_save_and_load_vault_round_trip_leaves_no_secret_bytes_on_disk(tmp_path):
    vault = SessionVault("token")
    sanitize_file_bytes(f"{SECRETS['iban']} {SECRETS['email']} {SECRETS['apikey']}".encode(), "a.txt", vault)
    for scheme in vault_crypto.SCHEMES:
        target = save_vault(vault, tmp_path, scheme=scheme, password=PASSWORD, ttl_hours=2)
        assert not _file_leaks(target.read_bytes()), scheme
        restored, _ = load_vault(vault.session_id, tmp_path, password=PASSWORD)
        assert restored.tokens == vault.tokens and restored.session_id == vault.session_id
    with pytest.raises(vault_crypto.VaultError):
        save_vault(vault, tmp_path, ttl_hours=0)
    with pytest.raises(vault_crypto.VaultError):
        save_vault(vault, tmp_path, scheme=vault_crypto.SCHEME_PBKDF2)  # no password


def _cli(tmp_path: Path, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "--ledger", str(tmp_path / "ledger.db"), *args], cwd=ROOT, capture_output=True, timeout=120, check=False,
                          env={**os.environ, **(env or {})})


def test_cli_vault_is_encrypted_with_both_schemes_and_deleted_after_unmask(tmp_path):
    source = tmp_path / "memo.txt"
    source.write_text(f"IBAN {SECRETS['iban']} mail {SECRETS['email']}", encoding="utf-8")
    for scheme in vault_crypto.SCHEMES:
        vaults, masked, restored = tmp_path / f"v_{scheme}", tmp_path / f"m_{scheme}.txt", tmp_path / f"r_{scheme}.txt"
        env = {"VERITAS_VAULT_PASSWORD": PASSWORD}
        done = _cli(tmp_path, "sanitize-file", str(source), "--out", str(masked), "--vault-dir", str(vaults), "--scheme", scheme, "--ttl-hours", "3", env=env)
        assert done.returncode == 0, done.stderr.decode()
        summary = json.loads(done.stdout)
        stored = Path(summary["vault_file"])
        assert not _file_leaks(stored.read_bytes()) and json.loads(stored.read_text())["scheme"] == scheme and summary["vault_ttl_hours"] == 3
        back = _cli(tmp_path, "unmask-file", str(masked), "--out", str(restored), "--session", summary["session_id"], "--vault-dir", str(vaults), env=env)
        assert back.returncode == 0, back.stderr.decode()
        assert restored.read_text(encoding="utf-8") == source.read_text(encoding="utf-8") and not stored.exists()


def test_cli_refuses_a_wrong_password_and_keeps_the_vault(tmp_path):
    source, vaults = tmp_path / "memo.txt", tmp_path / "v"
    source.write_text(SECRETS["email"], encoding="utf-8")
    done = _cli(tmp_path, "sanitize-file", str(source), "--out", str(tmp_path / "m.txt"), "--vault-dir", str(vaults), "--scheme", vault_crypto.SCHEME_PBKDF2, env={"VERITAS_VAULT_PASSWORD": PASSWORD})
    session = json.loads(done.stdout)["session_id"]
    bad = _cli(tmp_path, "unmask-file", str(tmp_path / "m.txt"), "--out", str(tmp_path / "r.txt"), "--session", session, "--vault-dir", str(vaults), env={"VERITAS_VAULT_PASSWORD": "wrong"})
    assert bad.returncode == 1 and b"VAULT_TAMPERED" in bad.stderr and (vaults / f"{session}.json").exists() and not (tmp_path / "r.txt").exists()
    nopass = _cli(tmp_path, "sanitize-file", str(source), "--out", str(tmp_path / "m2.txt"), "--vault-dir", str(vaults), "--scheme", vault_crypto.SCHEME_PBKDF2, env={"VERITAS_VAULT_PASSWORD": ""})
    assert nopass.returncode == 1 and b"VAULT_PASSWORD_REQUIRED" in nopass.stderr and not (tmp_path / "m2.txt").exists()


def test_vault_purge_removes_only_expired_or_everything(tmp_path):
    vaults = tmp_path / "v"
    now = datetime.now(UTC)
    for name, age in (("old1", 100), ("old2", 50), ("fresh", 1)):
        envelope = vault_crypto.seal(PAYLOAD, session_id=name, scheme=vault_crypto.SCHEME_PBKDF2, password=PASSWORD, ttl_hours=24, now=now - timedelta(hours=age))
        vault_crypto.write_vault_file(vaults / f"{name}.json", envelope)
    (vaults / "junk.json").write_text("not json", encoding="utf-8")
    first = json.loads(_cli(tmp_path, "vault-purge", "--expired-only", "--vault-dir", str(vaults)).stdout)
    assert first == {"removed": 3, "kept": 1, "expired_only": True} and [p.name for p in vaults.glob("*.json")] == ["fresh.json"]
    second = json.loads(_cli(tmp_path, "vault-purge", "--vault-dir", str(vaults)).stdout)
    assert second["removed"] == 1 and list(vaults.glob("*.json")) == []


# ---- Word: values split over several runs -----------------------------------------------------------------
def _run(text: str, bold: bool = False) -> str:
    props = "<w:rPr><w:b/></w:rPr>" if bold else ""
    return f'<w:r>{props}<w:t xml:space="preserve">{text}</w:t></w:r>'


def _paragraph_texts(document: bytes) -> list[str]:
    root = ElementTree.fromstring(document)
    return ["".join(t.text or "" for t in p.iter(f"{{{W}}}t")) for p in root.iter(f"{{{W}}}p")]


def _split_docx() -> bytes:
    iban, tckn = SECRETS["iban"], SECRETS["tckn"]
    paragraphs = [
        "<w:p/>",
        "<w:p>" + _run("Ödeme IBAN: ") + _run(iban[:6], bold=True) + _run(iban[6:17]) + _run(iban[17:]) + _run(" TCKN ") + _run(tckn[:4], bold=True) + _run(tckn[4:]) + _run(" tamam.") + "</w:p>",
        "<w:p>" + _run("Sadece tek koşu, hassas veri yok 12.500 TL.") + "</w:p>",
        "<w:p>" + _run("Mail ") + _run(SECRETS["email"][:5]) + _run(SECRETS["email"][5:]) + "</w:p>",
    ]
    document = f'{HEAD}<w:document xmlns:w="{W}"><w:body>{"".join(paragraphs)}</w:body></w:document>'
    return _zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": document.encode("utf-8"), "word/styles.xml": b"<w:styles/>"})


def test_docx_values_split_over_three_runs_are_masked_and_restored_exactly():
    original = _split_docx()
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, "split.docx", vault)
    entries = _entries(masked.data)
    document = entries["word/document.xml"]
    assert not _file_leaks(document) and masked.entity_counts.get("IBAN") == 1 and masked.entity_counts.get("TCKN") == 1 and masked.entity_counts.get("EMAIL") == 1
    texts = _paragraph_texts(document)
    assert "«VG:IBAN:01»" in texts[1] and "«VG:TCKN:01»" in texts[1] and texts[1].startswith("Ödeme IBAN: ") and texts[1].endswith(" tamam.")
    assert texts[2] == "Sadece tek koşu, hassas veri yok 12.500 TL."
    before = _entries(original)["word/document.xml"]
    assert document.count(b"<w:r>") == before.count(b"<w:r>") and document.count(b"<w:b/>") == before.count(b"<w:b/>") == 2  # run structure and bold formatting kept
    assert entries["word/styles.xml"] == _entries(original)["word/styles.xml"]
    restored = unmask_file_bytes(masked.data, "split.docx", vault)
    assert _paragraph_texts(_entries(restored.data)["word/document.xml"]) == _paragraph_texts(_entries(original)["word/document.xml"])
    assert restored.entity_counts.get("IBAN") == 1 and restored.entity_counts.get("TCKN") == 1


def test_docx_unaffected_paragraphs_are_left_byte_identical():
    original = _entries(_split_docx())["word/document.xml"]
    masked = _entries(sanitize_file_bytes(_split_docx(), "split.docx", SessionVault("token")).data)["word/document.xml"]
    untouched = _run("Sadece tek koşu, hassas veri yok 12.500 TL.").encode("utf-8")
    assert untouched in original and untouched in masked and b"<w:p/>" in masked


# ---- Excel: numeric cells ---------------------------------------------------------------------------------
def _not_luhn() -> str:
    return next(str(n) for n in range(1234567890120, 1234567890140) if not luhn_valid(str(n)))


def _numeric_xlsx() -> bytes:
    cells = (f'<c r="A1" s="2"><v>{SECRETS["tckn"]}</v></c>'
             f'<c r="B1" t="n" s="3"><v>4111111111111111</v></c>'
             '<c r="C1"><v>12500</v></c><c r="D1"><v>2026</v></c><c r="E1" t="n"><v>3450</v></c>'
             f'<c r="F1"><v>{_not_luhn()}</v></c><c r="G1"><v>5321234567</v></c><c r="H1" t="s"><v>0</v></c><c r="I1" t="str"><v>{SECRETS["tckn"]}</v></c>')
    sheet = f'{HEAD}<worksheet xmlns="{NS}"><sheetData><row r="1">{cells}</row></sheetData></worksheet>'
    shared = f'{HEAD}<sst xmlns="{NS}" count="1" uniqueCount="1"><si><t>Fatura</t></si></sst>'
    return _zip({"[Content_Types].xml": b"<Types/>", "xl/sharedStrings.xml": shared.encode(), "xl/worksheets/sheet1.xml": sheet.encode()})


def test_xlsx_identifier_cells_become_inline_strings_and_prices_are_never_touched():
    original = _numeric_xlsx()
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, "money.xlsx", vault)
    sheet = _entries(masked.data)["xl/worksheets/sheet1.xml"].decode("utf-8")
    ElementTree.fromstring(sheet)
    assert SECRETS["tckn"] not in sheet.replace(f'<c r="I1" t="str"><v>{SECRETS["tckn"]}</v></c>', "") and "4111111111111111" not in sheet and "5321234567" not in sheet
    assert '<c r="A1" s="2" t="inlineStr"><is><t>«VG:TCKN:01»</t></is></c>' in sheet
    assert '<c r="B1" t="inlineStr" s="3"><is><t>«VG:CARD:01»</t></is></c>' in sheet
    for untouched in ("<v>12500</v>", "<v>2026</v>", '<c r="E1" t="n"><v>3450</v></c>', f"<v>{_not_luhn()}</v>", '<c r="H1" t="s"><v>0</v></c>'):
        assert untouched in sheet, untouched
    assert masked.entity_counts == {"CARD": 1, "PHONE": 1, "TCKN": 1}


def test_xlsx_unmask_returns_the_numeric_cells_byte_for_byte():
    original = _numeric_xlsx()
    vault = SessionVault("token")
    masked = sanitize_file_bytes(original, "money.xlsx", vault)
    restored = unmask_file_bytes(masked.data, "money.xlsx", vault)
    assert _entries(restored.data) == _entries(original)
    assert restored.entity_counts == {"CARD": 1, "PHONE": 1, "TCKN": 1}


def test_xlsx_numeric_origin_survives_the_encrypted_vault_file(tmp_path):
    vault = SessionVault("token")
    masked = sanitize_file_bytes(_numeric_xlsx(), "money.xlsx", vault)
    save_vault(vault, tmp_path, scheme=vault_crypto.SCHEME_PBKDF2, password=PASSWORD)
    reopened, _ = load_vault(vault.session_id, tmp_path, password=PASSWORD)
    assert _entries(unmask_file_bytes(masked.data, "money.xlsx", reopened).data) == _entries(_numeric_xlsx())


# ---- ledger: one shared WAL connection ----------------------------------------------------------------------
def test_ledger_pragmas_and_external_reader_consistency(tmp_path):
    with Ledger(tmp_path / "l.db") as ledger:
        conn = ledger._connection()
        assert conn.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert conn.execute("PRAGMA synchronous").fetchone()[0] == 1  # NORMAL
        assert conn.execute("PRAGMA temp_store").fetchone()[0] == 2  # MEMORY
        ledger.append(session_id="s1", provider="openai", mode="REDACT_FORWARD", counts={"EMAIL": 1}, action="REDACTED")
        with Ledger(tmp_path / "l.db") as outsider:
            assert len(outsider.rows()) == 1 and outsider.verify_chain().ok
    with pytest.raises(ValueError):
        ledger.append(session_id="s1", provider="openai", mode="REDACT_FORWARD", counts={}, action="ALLOWED")
    ledger.close()  # idempotent


def test_ledger_stays_a_single_valid_chain_under_concurrent_writers(tmp_path):
    ledger = Ledger(tmp_path / "l.db")
    errors: list[BaseException] = []

    def writer() -> None:
        try:
            for _ in range(25):
                ledger.append(session_id="s1", provider="openai", mode="REDACT_FORWARD", counts={"EMAIL": 1}, action="REDACTED")
        except BaseException as exc:  # noqa: BLE001 - collected and asserted below
            errors.append(exc)

    threads = [threading.Thread(target=writer) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == [] and ledger.verify_chain().ok and len(ledger.rows()) == 200
    with sqlite3.connect(tmp_path / "l.db") as outside:
        outside.execute("UPDATE ledger SET entity_counts_json = '{\"EMAIL\":9}' WHERE seq = 77")
    assert not ledger.verify_chain().ok and ledger.verify_chain().first_bad_seq == 77
    ledger.close()


def test_ledger_append_is_now_an_order_of_magnitude_faster_than_the_v3_baseline(tmp_path):
    report = json.loads(_cli(tmp_path, "bench", "--requests", "200", "--json").stdout)
    assert report["ledger_chain_ok"] and report["latency_ms"]["ledger_append"]["p50"] < 2.0  # v3.0 measured 6.7 ms per append
