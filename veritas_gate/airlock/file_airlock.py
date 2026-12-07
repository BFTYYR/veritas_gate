"""Multi-format file airlock (pure stdlib): mask a document before it is pasted, uploaded or sent to a model, and restore it later.

Formats: .txt .md .log .csv .json .xml, and the Office containers .docx (word/document.xml, header*.xml, footer*.xml)
and .xlsx (xl/sharedStrings.xml, xl/worksheets/sheet*.xml; inline strings only, numeric cells are never touched).

Structure is preserved: only the text *inside* strings / text nodes is replaced by `«VG:KIND:NN»` tokens, so the masked file
is still valid JSON / XML / CSV / OOXML. Restoring with the same SessionVault gives every text and zip entry back unchanged.
Limits: a secret split across two Word runs is not recognised; UTF-16 text files are refused.

Hard caps (all rejected before any content is processed): input 5 MB, 10 MB unzipped, 200 zip entries, no `../` or absolute
zip paths, no DOCTYPE / ENTITY in any XML part (XXE and entity-expansion bombs).
"""
from __future__ import annotations

import csv
import io
import json
import os
import posixpath
import re
import sqlite3
import zipfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from html import unescape
from pathlib import Path
from xml.etree import ElementTree

from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, tokenize_text
from veritas_gate.policy.rules import PolicyRules

MAX_INPUT_BYTES = 5 * 1024 * 1024
MAX_UNZIPPED_BYTES = 10 * 1024 * 1024
MAX_ZIP_ENTRIES = 200
PLAIN_KINDS = frozenset({"txt", "md", "log", "csv", "json", "xml"})
ZIP_KINDS = frozenset({"docx", "xlsx"})
SUPPORTED_KINDS = tuple(sorted(PLAIN_KINDS | ZIP_KINDS))

_JSON_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
_XML_TOKEN = re.compile(r"<!\[CDATA\[.*?\]\]>|<!--.*?-->|<\?.*?\?>|<[^>]*>", re.DOTALL)
_XML_ATTR = re.compile(r"""(\s[\w:.-]+\s*=\s*)(?:"([^"]*)"|'([^']*)')""")
_DOCTYPE = re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.IGNORECASE)
_DOCX_PART = re.compile(r"word/(?:document|header\d*|footer\d*)\.xml")
_XLSX_PART = re.compile(r"xl/(?:sharedStrings|worksheets/sheet\d+)\.xml")

TextOp = Callable[[str], str]


class AirlockError(ValueError):
    """A file was refused. `code` is stable and safe to show or log (it never contains file content)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class FileResult:
    data: bytes
    entity_counts: dict[str, int]
    session_id: str
    kind: str


def file_kind(filename: str) -> str:
    name = re.split(r"[\\/]", filename or "")[-1]
    kind = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if kind not in PLAIN_KINDS | ZIP_KINDS:
        raise AirlockError("UNSUPPORTED_FORMAT", f"supported: {', '.join('.' + k for k in SUPPORTED_KINDS)}")
    return kind


# -- text operations -----------------------------------------------------------------------------------------
def _mask_op(vault: SessionVault, rules: PolicyRules | None, counts: dict[str, int]) -> TextOp:
    def op(text: str) -> str:
        result = tokenize_text(text, vault, rules)
        for kind, n in result.counts.items():
            counts[kind] = counts.get(kind, 0) + n
        return result.text
    return op


def _unmask_op(vault: SessionVault, counts: dict[str, int]) -> TextOp:
    def op(text: str) -> str:
        if "VG:" in text or vault.mode == "fpe":
            for token in vault.tokens:
                if token in text:
                    kind = vault.kind_of(token) or "UNKNOWN"
                    counts[kind] = counts.get(kind, 0) + text.count(token)
        return detokenize_text(text, vault)
    return op


def _json_transform(text: str, op: TextOp) -> str:
    def swap(match: re.Match) -> str:
        try:
            value = json.loads(match.group(0))
        except ValueError:
            return match.group(0)
        changed = op(value)
        return match.group(0) if changed == value else json.dumps(changed, ensure_ascii=False)
    return _JSON_STRING.sub(swap, text)


def _escape_text(value: str) -> str:
    return value.replace("&", "&amp;").replace("<", "&lt;")


def _local_name(tag: str) -> str:
    return tag.strip("<>/ ").split()[0].split(":")[-1] if tag.strip("<>/ ") else ""


def _xml_transform(text: str, op: TextOp, parents: frozenset[str] | None, attributes: bool) -> str:
    """Mask text nodes whose element is in `parents` (all when None); with `attributes` also attribute values, CDATA and comments."""
    out: list[str] = []
    cursor = 0
    open_name: str | None = None

    def text_node(raw: str) -> str:
        if not raw.strip() or (parents is not None and open_name not in parents):
            return raw
        value = unescape(raw)
        changed = op(value)
        return raw if changed == value else _escape_text(changed)

    def attr_swap(match: re.Match) -> str:
        quote, raw = ('"', match.group(2)) if match.group(2) is not None else ("'", match.group(3))
        value = unescape(raw)
        changed = op(value)
        if changed == value:
            return match.group(0)
        return f"{match.group(1)}{quote}{_escape_text(changed).replace(quote, '&quot;' if quote == chr(34) else '&apos;')}{quote}"

    for match in _XML_TOKEN.finditer(text):
        out.append(text_node(text[cursor:match.start()]))
        raw = match.group(0)
        if raw.startswith("<![CDATA["):
            out.append(f"<![CDATA[{op(raw[9:-3])}]]>" if attributes else raw)
            open_name = None
        elif raw.startswith("<!--"):
            out.append(f"<!--{op(raw[4:-3])}-->" if attributes else raw)
        elif raw.startswith("<?") or raw.startswith("<!"):
            out.append(raw)
        elif raw.startswith("</"):
            out.append(raw)
            open_name = None
        else:
            out.append(_XML_ATTR.sub(attr_swap, raw) if attributes else raw)
            open_name = None if raw.endswith("/>") else _local_name(raw)
        cursor = match.end()
    out.append(text_node(text[cursor:]))
    return "".join(out)


# -- guards --------------------------------------------------------------------------------------------------
def _reject_xxe(payload: bytes) -> None:
    if _DOCTYPE.search(payload):
        raise AirlockError("XXE_REJECTED", "XML with DOCTYPE or ENTITY declarations is refused")


def _check_member_name(name: str) -> None:
    normalised = name.replace("\\", "/")
    parts = [p for p in normalised.split("/") if p]
    if normalised.startswith("/") or re.match(r"^[A-Za-z]:", normalised) or ".." in parts or posixpath.isabs(normalised):
        raise AirlockError("PATH_TRAVERSAL_REJECTED", "zip entry path escapes the archive")


def _well_formed(payload: bytes) -> None:
    try:
        ElementTree.fromstring(payload)
    except ElementTree.ParseError as exc:
        raise AirlockError("INVALID_FORMAT", "XML is not well-formed") from exc


def _decode(data: bytes) -> str:
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AirlockError("ENCODING_REJECTED", "text files must be UTF-8") from exc


def _csv_rows(text: str) -> int | None:
    try:
        return sum(1 for _ in csv.reader(io.StringIO(text, newline="")))
    except csv.Error:
        return None


def _plain_transform(data: bytes, kind: str, op: TextOp) -> bytes:
    text = _decode(data)
    if kind == "json":
        result = _json_transform(text, op)
        try:
            json.loads(text)
        except ValueError:
            return result.encode("utf-8")  # not valid JSON to begin with: still masked, nothing to preserve
        try:
            json.loads(result)
        except ValueError as exc:
            raise AirlockError("STRUCTURE_BROKEN", "the result is no longer valid JSON") from exc
        return result.encode("utf-8")
    if kind == "xml":
        _reject_xxe(data)
        _well_formed(data)
        result = _xml_transform(text, op, None, True)
        _well_formed(result.encode("utf-8"))
        return result.encode("utf-8")
    result = op(text)
    if kind == "csv" and _csv_rows(text) != _csv_rows(result):
        raise AirlockError("STRUCTURE_BROKEN", "the CSV row structure changed")
    return result.encode("utf-8")


def _zip_transform(data: bytes, kind: str, op: TextOp) -> bytes:
    part = _DOCX_PART if kind == "docx" else _XLSX_PART
    try:
        source = zipfile.ZipFile(io.BytesIO(data))
        infos = source.infolist()
    except (zipfile.BadZipFile, OSError) as exc:
        raise AirlockError("INVALID_FORMAT", f"not a valid .{kind} container") from exc
    if len(infos) > MAX_ZIP_ENTRIES or sum(info.file_size for info in infos) > MAX_UNZIPPED_BYTES:
        raise AirlockError("ZIP_BOMB_REJECTED", f"more than {MAX_ZIP_ENTRIES} entries or {MAX_UNZIPPED_BYTES // (1024 * 1024)} MB unzipped")
    for info in infos:
        _check_member_name(info.filename)
    budget = MAX_UNZIPPED_BYTES
    processed = 0
    sink = io.BytesIO()
    with source, zipfile.ZipFile(sink, "w") as target:
        for info in infos:
            payload = b""
            if not info.is_dir():
                try:
                    with source.open(info) as handle:
                        payload = handle.read(budget + 1)  # headers can lie: the real size is what counts
                except (RuntimeError, NotImplementedError, zipfile.BadZipFile, zlib.error, OSError) as exc:
                    raise AirlockError("INVALID_FORMAT", "an archive entry cannot be read (encrypted or corrupt)") from exc
                budget -= len(payload)
                if budget < 0:
                    raise AirlockError("ZIP_BOMB_REJECTED", "entries unzip to more than the allowed size")
                if info.filename.lower().endswith((".xml", ".rels")):
                    _reject_xxe(payload)
                if part.fullmatch(info.filename):
                    payload = _xml_transform(_decode(payload), op, frozenset({"t", "instrText"} if kind == "docx" else {"t"}), False).encode("utf-8")
                    _well_formed(payload)
                    processed += 1
            member = zipfile.ZipInfo(info.filename, info.date_time)
            member.compress_type, member.external_attr, member.create_system = info.compress_type, info.external_attr, info.create_system
            target.writestr(member, payload)
    if processed == 0:
        raise AirlockError("INVALID_FORMAT", f"no text part found: this is not a regular .{kind}")
    return sink.getvalue()


def _run(data: bytes, filename: str, op: TextOp) -> tuple[bytes, str]:
    kind = file_kind(filename)
    if len(data) > MAX_INPUT_BYTES:
        raise AirlockError("FILE_TOO_LARGE", f"files are limited to {MAX_INPUT_BYTES // (1024 * 1024)} MB")
    return (_zip_transform(data, kind, op) if kind in ZIP_KINDS else _plain_transform(data, kind, op)), kind


# -- public API ----------------------------------------------------------------------------------------------
def sanitize_file_bytes(data: bytes, filename: str, vault: SessionVault | None = None, policy: PolicyRules | None = None) -> FileResult:
    """Masked copy of the file, per-kind entity counts and the session id needed to restore it."""
    vault = SessionVault("token") if vault is None else vault
    counts: dict[str, int] = {}
    masked, kind = _run(data, filename, _mask_op(vault, policy, counts))
    return FileResult(masked, dict(sorted(counts.items())), vault.session_id, kind)


def unmask_file_bytes(data: bytes, filename: str, vault: SessionVault) -> FileResult:
    """Put the original values back with the vault that masked the file."""
    counts: dict[str, int] = {}
    restored, kind = _run(data, filename, _unmask_op(vault, counts))
    return FileResult(restored, dict(sorted(counts.items())), vault.session_id, kind)


def record_file_event(ledger: Ledger, *, mode: str, session_id: str, kind: str, counts: dict[str, int], action: str) -> bool:
    """One ledger row per file operation: kind, counts, action. Never a file name, never a value. False if the ledger failed."""
    provider = "file_" + (kind if kind in SUPPORTED_KINDS else "unknown")
    return _append(ledger, session_id=session_id, provider=provider, mode=mode, counts=counts, action=action)


def record_rejection(ledger: Ledger, *, mode: str, code: str, session_id: str) -> bool:
    provider = "file_" + re.sub(r"[^a-z0-9]+", "_", code.lower()).strip("_")
    return _append(ledger, session_id=session_id, provider=provider, mode=mode, counts={}, action="FILE_REJECTED")


def _append(ledger: Ledger, **fields: object) -> bool:
    try:
        ledger.append(**fields)  # type: ignore[arg-type]
    except (sqlite3.Error, OSError, ValueError):
        return False
    return True


# -- vault files for the CLI (the HTTP proxy keeps vaults in memory) -----------------------------------------
def vault_dir(override: str | None = None) -> Path:
    return Path(override or os.environ.get("VERITAS_VAULT_DIR") or Path.home() / ".veritas_gate" / "vaults")


def save_vault(vault: SessionVault, directory: Path) -> Path:
    """The vault maps tokens back to the real values, so the file is as sensitive as the original document: keep it local, delete it after use."""
    directory.mkdir(parents=True, exist_ok=True)
    target = directory / f"{vault.session_id}.json"
    descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(vault.export_state(), handle, ensure_ascii=False)
    return target


def load_vault(session_id: str, directory: Path) -> tuple[SessionVault, Path]:
    if not session_id.isalnum() or len(session_id) > 64:
        raise AirlockError("INVALID_SESSION", "session id must be alphanumeric")
    target = directory / f"{session_id}.json"
    try:
        state = json.loads(target.read_text(encoding="utf-8"))
        return SessionVault.from_state(state), target
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise AirlockError("UNKNOWN_SESSION", "no stored vault for this session id") from exc
