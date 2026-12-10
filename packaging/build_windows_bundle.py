"""Build the portable Windows bundle: `artifacts/release/veritas_gate_win_portable.zip`.

The zip holds the package, the launcher, the opt-in autostart script and the README, and nothing else: no tests, no git
data, no databases, no keys or env files, no bytecode. `verify_clean` re-opens the finished archive and refuses it
(exit 1) if a single forbidden member is inside, so `CLEAN=True` is a measured fact, not a promise.

    python packaging/build_windows_bundle.py [--out artifacts/release/veritas_gate_win_portable.zip]

The build only reads the repository and writes the zip; it never touches the Startup folder or the registry.
"""
from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "artifacts" / "release" / "veritas_gate_win_portable.zip"
TOP = "veritas_gate_portable"
FIXED_TIME = (2026, 12, 7, 0, 0, 0)  # veri-kaynagi: zip tarihleri sabit; ayni kaynak her seferinde ayni bayti uretir
INCLUDE_FILES = ("launch_veritas_gate.pyw", "install_veritas_startup.ps1", "README.md", "pyproject.toml")
BATCH_FILES = ("install_audit_pilot.bat", "uninstall_veritas_gate.bat")  # shipped with CRLF line ends so cmd.exe runs them exactly as written
FORBIDDEN = ("*/tests/*", "*/.git/*", "*/.git", "*/.github/*", "*__pycache__*", "*.pyc", "*.pyo", "*.db", "*.db-*", "*.sqlite*", "*.pem", "*.key", "*.p12", "*.pfx",
             "*/.env", "*/.env.*", "*.env", "*/secrets/*", "*/artifacts/*", "*/.pytest_cache/*", "*/.ruff_cache/*", "*test_*", "*/conftest.py")
RUN_CMD = (
    "@echo off\r\n"
    "rem VERITAS-GATE portable: starts the local gateway on 127.0.0.1:8787 (needs Python 3.12+ on PATH)\r\n"
    "cd /d \"%~dp0\"\r\n"
    "python -m veritas_gate serve %*\r\n"
)
EXAMPLE_POLICY = {
    "exact_terms": [],
    "custom_patterns": [],
    "agents": {},
    "allowed_binaries": [],
    "allowed_upstream_hosts": ["api.openai.com", "api.anthropic.com"],
    "agent_quotas": {"*": {"max_requests_per_hour": 600, "max_payload_bytes": 2_000_000}},
}


def _members() -> list[tuple[str, bytes]]:
    members: dict[str, bytes] = {}
    package = ROOT / "veritas_gate"
    for path in sorted(package.rglob("*")):
        if path.is_file() and "__pycache__" not in path.parts and path.suffix not in {".pyc", ".pyo"}:
            members[f"{TOP}/{path.relative_to(ROOT).as_posix()}"] = path.read_bytes()
    for name in INCLUDE_FILES:
        members[f"{TOP}/{name}"] = (ROOT / name).read_bytes()
    for name in BATCH_FILES:
        text = (ROOT / name).read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        members[f"{TOP}/{name}"] = text
    members[f"{TOP}/run_veritas_gate.cmd"] = RUN_CMD.encode("ascii")
    members[f"{TOP}/veritas_policy.example.json"] = (json.dumps(EXAMPLE_POLICY, indent=2) + "\n").encode("utf-8")
    return sorted(members.items())


def forbidden_members(names: list[str]) -> list[str]:
    return [n for n in names if any(fnmatch.fnmatch(n.lower(), pattern) for pattern in FORBIDDEN)]


def build(out: Path) -> Path:
    out.parent.mkdir(parents=True, exist_ok=True)
    scratch = out.with_name(out.name + ".tmp")
    with zipfile.ZipFile(scratch, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, payload in _members():
            info = zipfile.ZipInfo(name, FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, payload)
    scratch.replace(out)
    return out


def verify_clean(archive_path: Path) -> tuple[bool, list[str], int]:
    with zipfile.ZipFile(archive_path) as archive:
        names = archive.namelist()
        bad = forbidden_members(names)
        has_core = all(f"{TOP}/{required}" in names for required in ("veritas_gate/__main__.py", "veritas_gate/web/app.js", "veritas_gate/installer/windows_installer.py", "install_veritas_startup.ps1", "launch_veritas_gate.pyw", *BATCH_FILES))
    return (not bad and has_core), bad, len(names)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the portable Windows zip of VERITAS-GATE")
    parser.add_argument("--out", default=str(DEFAULT_OUT))
    args = parser.parse_args(argv)
    target = build(Path(args.out))
    clean, bad, count = verify_clean(target)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    Path(str(target) + ".sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii")
    print(json.dumps({"zip": str(target), "bytes": target.stat().st_size, "entries": count, "sha256": digest, "CLEAN": clean, "forbidden": bad}))
    print(f"CLEAN={clean}")
    return 0 if clean else 1


if __name__ == "__main__":
    sys.exit(main())
