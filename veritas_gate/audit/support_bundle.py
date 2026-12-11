"""Customer support bundle: one zip a customer can e-mail, holding counters and health only.

Contents: version, Python/OS summary, config.json (mode, profile, redaction_mode and port only), audit_meta counters, license status
(validity, tier and expiry only: never the token, the organisation or a key), the doctor result and a SHA-256 MANIFEST.
No raw PII, no API key, no ledger rows, no prompt text and no paths are ever collected.
"""
from __future__ import annotations

import ast
import hashlib
import io
import json
import platform
import sys
import tempfile
import zipfile
from pathlib import Path

from veritas_gate import __version__
from veritas_gate.audit.audit_mode import META_KEYS, _read_meta
from veritas_gate.engine.fpe_bridge import feistel_digits
from veritas_gate.licensing import offline_license

CONFIG_KEYS = {"mode": 24, "profile": 40, "redaction_mode": 12}
_PROBE_DIGITS = "123456789012"
_FIXED_TIME = (2026, 1, 1, 0, 0, 0)


def external_dependencies(package_dir: Path | None = None) -> list[str]:
    """Top-level imported modules that are neither standard library nor this package (expected: none)."""
    root = package_dir or Path(__file__).resolve().parents[1]
    found: set[str] = set()
    for source in sorted(root.rglob("*.py")):
        try:
            tree = ast.parse(source.read_text(encoding="utf-8-sig"))
        except (OSError, SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else [node.module or ""] if isinstance(node, ast.ImportFrom) and node.level == 0 else []
            found.update(name.split(".")[0] for name in names if name)
    found -= set(sys.stdlib_module_names) | {"veritas_gate", "__future__", ""}
    return sorted(found)


def fpe_self_check() -> dict:
    """A fixed-key Feistel round trip: the cipher must change the digits and decrypt back to them."""
    key = hashlib.sha256(b"veritas-gate-doctor").digest()
    try:
        fake = feistel_digits(key, _PROBE_DIGITS, 7)
        ok = fake != _PROBE_DIGITS and len(fake) == len(_PROBE_DIGITS) and feistel_digits(key, fake, 7, decrypt=True) == _PROBE_DIGITS
    except (ValueError, TypeError):
        ok = False
    return {"ok": ok, "detail": "feistel round trip" if ok else "feistel round trip failed"}


def redacted_config(path: Path | None) -> dict:
    """Only the three choice words and the port, each type- and length-checked; everything else in the file is dropped."""
    clean: dict[str, object] = {}
    try:
        stored = json.loads(path.read_text(encoding="utf-8-sig")) if path else {}
    except (OSError, ValueError):
        stored = {}
    if isinstance(stored, dict):
        for key, limit in CONFIG_KEYS.items():
            value = stored.get(key)
            if isinstance(value, str) and value.replace("-", "").replace("_", "").isalnum() and len(value) <= limit:
                clean[key] = value
        port = stored.get("port")
        if isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535:
            clean["port"] = port
    return clean


def build_files(doctor: dict, license_summary: dict, audit_db: Path | None, config_path: Path | None) -> dict[str, bytes]:
    meta = _read_meta(audit_db) if audit_db else dict.fromkeys(META_KEYS, 0)
    shown_license = {key: license_summary.get(key) for key in ("valid", "code", "tier", "exp")}
    parts = {
        "version.json": {"veritas_gate": __version__},
        "environment.json": {"python": platform.python_version(), "implementation": platform.python_implementation(), "system": platform.system(),
                             "release": platform.release(), "machine": platform.machine()},
        "config.json": redacted_config(config_path),
        "audit_meta.json": meta,
        "license_status.json": shown_license,
        "doctor.json": doctor,
    }
    files = {name: (json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8") for name, value in parts.items()}
    manifest = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in sorted(files.items()))
    files["MANIFEST.sha256"] = manifest.encode("ascii")
    return files


def _zip_into(target, files: dict[str, bytes]) -> None:
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in sorted(files.items()):
            archive.writestr(zipfile.ZipInfo(name, _FIXED_TIME), data)


def bundle_bytes(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    _zip_into(buffer, files)
    return buffer.getvalue()


def write_bundle(out: Path, files: dict[str, bytes]) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=out.parent, suffix=".tmp", delete=False) as handle:
        scratch = Path(handle.name)
    _zip_into(scratch, files)
    scratch.replace(out)
    return out


def installed_license_summary() -> dict:
    """The installed license without token, organisation or key (a missing license is a normal state)."""
    path = offline_license.default_license_path()
    if not path.is_file():
        return {"valid": False, "code": "NO_LICENSE", "tier": None, "exp": None, "seats": None, "features": []}
    try:
        keys = offline_license.load_public_keys(None)
    except (OSError, ValueError):
        keys = {}
    return offline_license.status_summary(offline_license.verify_token(offline_license.read_token(str(path)), keys))


def cockpit_doctor(chain_status: str, chain_ok: bool, chain_entries: int) -> dict:
    """Health summary for the cockpit download: names and booleans only, no paths and no hashes."""
    external, fpe = external_dependencies(), fpe_self_check()
    checks = [("ledger chain intact", chain_ok), ("external dependencies", not external), ("fpe self-check", fpe["ok"])]
    healthy = all(ok for _, ok in checks)
    return {"verdict": "PASS" if healthy else "FAIL", "version": __version__, "checks": [{"name": name, "ok": ok} for name, ok in checks],
            "chain": {"status": chain_status, "ok": chain_ok, "entries": chain_entries}, "dependencies": {"external": external, "count": len(external)}, "fpe": fpe}
