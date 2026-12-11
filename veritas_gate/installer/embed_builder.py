"""Zero-Python customer package: a zip that runs on a Windows PC with no Python installed and needs no administrator rights.

    python -B -m veritas_gate build-standalone --python-embed-dir D:\\python-3.12.x-embed-amd64 --out veritas_gate_standalone.zip

The embeddable Python (downloaded by the vendor beforehand; this tool never touches the network) is copied into `python\\`, its
`python3xx._pth` gets `..\\app` appended so the bundled package is importable, and the clean `veritas_gate` package goes into `app\\`.
The finished archive is re-opened and refused (exit 1, file removed) if a forbidden member (tests, .git, secrets, keys, env files,
bytecode, databases) is inside, so `CLEAN=True` is measured, not promised. 'Open_Control_Panel.bat' starts the Tk-free web cockpit (`web-panel`), so
the missing tkinter of the embeddable distribution does not matter.
"""
from __future__ import annotations

import fnmatch
import hashlib
import json
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOP = "veritas_gate_standalone"
FIXED_TIME = (2026, 12, 11, 0, 0, 0)
APP_LINE = r"..\app"
FORBIDDEN = ("*/tests/*", "*/.git/*", "*/.git", "*/.github/*", "*__pycache__*", "*.pyc", "*.pyo", "*.db", "*.db-*", "*.sqlite*", "*.pem", "*.key", "*.p12", "*.pfx",
             "*/.env", "*/.env.*", "*.env", "*/secrets/*", "*/artifacts/*", "*/.pytest_cache/*", "*/.ruff_cache/*", "*/test_*", "*/conftest.py")
EXTRA_FILES = ("launch_veritas_gate.pyw", "README.md", "pyproject.toml")
BATCH_FILES = {
    "Start_VeritasGate_Pilot.bat": (
        "@echo off\n"
        "rem VERITAS-GATE passive audit pilot. No administrator rights, no installation, nothing leaves this PC.\n"
        "cd /d \"%~dp0\"\n"
        "if not exist data mkdir data\n"
        "echo Starting the audit-only gateway on 127.0.0.1:8787 - close this window to stop it.\n"
        ".\\python\\python.exe -B -m veritas_gate --ledger data\\ledger.db serve --mode audit-only --audit-db data\\audit_ledger.db --port 8787\n"
        "pause\n"
    ),
    "Open_Control_Panel.bat": (
        "@echo off\n"
        "rem VERITAS-GATE web cockpit: starts the loopback gateway, waits until it is healthy and opens your browser. No Tk, no elevation.\n"
        "cd /d \"%~dp0\"\n"
        "if not exist data mkdir data\n"
        ".\\python\\python.exe -B -m veritas_gate web-panel --data-dir data\n"
        "pause\n"
    ),
    "Export_7Day_Risk_Report.bat": (
        "@echo off\n"
        "rem Writes the 7-day A4 shadow-AI risk report from the audit-only database (counts only, no raw data).\n"
        "cd /d \"%~dp0\"\n"
        ".\\python\\python.exe -B -m veritas_gate audit-report --db data\\audit_ledger.db --days 7 --out veritas_shadow_risk_report.html\n"
        "if errorlevel 1 (\n"
        "  echo Report failed. Run Start_VeritasGate_Pilot.bat first so the audit database exists.\n"
        "  pause\n"
        "  exit /b 1\n"
        ")\n"
        "start \"\" veritas_shadow_risk_report.html\n"
    ),
}


class BuildError(ValueError):
    """The request cannot produce a clean standalone package; nothing was written."""


def crlf(text: str) -> bytes:
    return text.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")


def patch_pth(raw: bytes) -> bytes:
    """Append `..\\app` once (idempotent), keeping the file's own line ending."""
    text = raw.decode("utf-8-sig")
    newline = "\r\n" if "\r\n" in text else "\n"
    lines = text.replace("\r\n", "\n").split("\n")
    if APP_LINE in (line.strip() for line in lines):
        return text.encode("utf-8")
    while lines and not lines[-1].strip():
        lines.pop()
    return (newline.join([*lines, APP_LINE]) + newline).encode("utf-8")


def _python_members(embed_dir: Path) -> dict[str, bytes]:
    if not embed_dir.is_dir() or not (embed_dir / "python.exe").is_file():
        raise BuildError("--python-embed-dir must hold python.exe")
    pth = sorted(embed_dir.glob("python*._pth"))
    if len(pth) != 1:
        raise BuildError("--python-embed-dir must hold exactly one python3xx._pth")
    members: dict[str, bytes] = {}
    for path in sorted(embed_dir.rglob("*")):
        if path.is_file():
            relative = path.relative_to(embed_dir).as_posix()
            members[f"{TOP}/python/{relative}"] = patch_pth(path.read_bytes()) if path == pth[0] else path.read_bytes()
    return members


def _app_members(root: Path) -> dict[str, bytes]:
    members: dict[str, bytes] = {}
    for path in sorted((root / "veritas_gate").rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix not in {".pyc", ".pyo"}:
            members[f"{TOP}/app/{path.relative_to(root).as_posix()}"] = path.read_bytes()
    for name in EXTRA_FILES:
        members[f"{TOP}/{name}"] = (root / name).read_bytes()
    for name, text in BATCH_FILES.items():
        members[f"{TOP}/{name}"] = crlf(text)
    return members


def forbidden_members(names: list[str]) -> list[str]:
    return [n for n in names if any(fnmatch.fnmatch(n.lower(), pattern) for pattern in FORBIDDEN)]


def manifest_text(members: dict[str, bytes]) -> bytes:
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {name.removeprefix(TOP + '/')}\n" for name, data in sorted(members.items())).encode("utf-8")


def build(embed_dir: Path, out: Path, root: Path | None = None) -> dict:
    source = root or ROOT
    members = {**_python_members(embed_dir), **_app_members(source)}
    members[f"{TOP}/SHA256_MANIFEST.txt"] = manifest_text(members)
    out.parent.mkdir(parents=True, exist_ok=True)
    scratch = out.with_name(out.name + ".tmp")
    with zipfile.ZipFile(scratch, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, payload in sorted(members.items()):
            info = zipfile.ZipInfo(name, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, payload)
    with zipfile.ZipFile(scratch) as archive:
        names = archive.namelist()
    bad = forbidden_members(names)
    core = all(f"{TOP}/{need}" in names for need in ("app/veritas_gate/__main__.py", "python/python.exe", "Start_VeritasGate_Pilot.bat", "Open_Control_Panel.bat",
                                                      "Export_7Day_Risk_Report.bat", "SHA256_MANIFEST.txt"))
    if bad or not core:
        scratch.unlink()
        raise BuildError(f"not clean, nothing written: forbidden={bad[:5]} core={core}")
    scratch.replace(out)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    Path(str(out) + ".sha256").write_text(f"{digest}  {out.name}\n", encoding="ascii")
    return {"zip": str(out), "bytes": out.stat().st_size, "entries": len(names), "sha256": digest, "CLEAN": True}


def main_build(embed_dir: str, out: str) -> int:
    try:
        result = build(Path(embed_dir), Path(out))
    except BuildError as exc:
        print(f"build-standalone refused: {exc}", flush=True)
        return 2
    print(json.dumps(result, ensure_ascii=False))
    print("CLEAN=True")
    return 0
