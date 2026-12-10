"""Per-user, zero-admin installer for the VERITAS-GATE audit pilot (pure stdlib).

    python -B -m veritas_gate install                 # dry run: prints the plan, writes nothing
    python -B -m veritas_gate install --apply         # copies the program, writes config.json
    python -B -m veritas_gate uninstall               # dry run
    python -B -m veritas_gate uninstall --apply       # removes program files + its own HKCU Run value
    python -B -m veritas_gate uninstall --apply --purge-data   # also deletes the audit ledger and reports

Layout under the install directory (default %LOCALAPPDATA%\\VeritasGate):

    app\\                 program copy (package + launch_veritas_gate.pyw)
    data\\                audit_ledger.db, ledger.db and generated reports. Uninstall never deletes this without --purge-data.
    config.json          mode / profile / redaction mode / port only. No API key or secret is ever stored.
    install_manifest.json  the files this installer wrote, so uninstall removes exactly those and nothing else.

The only registry value this module may touch is HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\VeritasGate, and only with
--autostart. The registry sits behind `RunKeyBackend`, so tests use `InMemoryRegistry` and never touch the host.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from veritas_gate import __version__
from veritas_gate.policy.profiles import PROFILE_NAMES

MODES = ("audit-only", "enforce")
REDACTION_MODES = ("mask", "fpe")
DEFAULT_PORT = 8787
MIN_PORT, MAX_PORT = 1024, 65535
CONFIG_NAME = "config.json"
MANIFEST_NAME = "install_manifest.json"
RUN_VALUE_NAME = "VeritasGate"
RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
DATA_FILES = ("audit_ledger.db", "ledger.db")  # named only for the uninstall report; the whole data directory is what --purge-data removes
CONFIG_SCHEMA = 1
_SKIP_DIRS = {"__pycache__"}
_SKIP_SUFFIXES = {".pyc", ".pyo"}


class InstallerError(ValueError):
    """The request is invalid or unsafe; nothing was written."""


class RunKeyBackend(Protocol):
    def get(self, name: str) -> str | None: ...

    def set(self, name: str, value: str) -> None: ...

    def delete(self, name: str) -> None: ...


class InMemoryRegistry:
    """Test double for HKCU\\...\\Run. Counts writes so a dry run can be proven write-free."""

    def __init__(self, initial: Mapping[str, str] | None = None) -> None:
        self.values: dict[str, str] = dict(initial or {})
        self.writes = 0

    def get(self, name: str) -> str | None:
        return self.values.get(name)

    def set(self, name: str, value: str) -> None:
        self.writes += 1
        self.values[name] = value

    def delete(self, name: str) -> None:
        self.writes += 1
        self.values.pop(name, None)


class WindowsRunKey:
    """HKCU Run key through winreg. Never opens HKLM."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OSError("autostart needs Windows")

    def get(self, name: str) -> str | None:
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_READ) as key:
                value, _kind = winreg.QueryValueEx(key, name)
        except FileNotFoundError:
            return None
        return str(value)

    def set(self, name: str, value: str) -> None:
        import winreg

        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)

    def delete(self, name: str) -> None:
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_SET_VALUE) as key:
                winreg.DeleteValue(key, name)
        except FileNotFoundError:
            pass


@dataclass(frozen=True)
class InstallOptions:
    install_dir: Path
    mode: str = "audit-only"
    profile: str = "default"
    redaction_mode: str = "mask"
    port: int = DEFAULT_PORT
    autostart: bool = False

    @property
    def app_dir(self) -> Path:
        return self.install_dir / "app"

    @property
    def data_dir(self) -> Path:
        return self.install_dir / "data"

    @property
    def config_path(self) -> Path:
        return self.install_dir / CONFIG_NAME

    @property
    def manifest_path(self) -> Path:
        return self.install_dir / MANIFEST_NAME


def default_install_dir(env: Mapping[str, str] | None = None) -> Path:
    local = (env if env is not None else os.environ).get("LOCALAPPDATA")
    if not local:
        raise InstallerError("LOCALAPPDATA is not set; pass --install-dir")
    return Path(local) / "VeritasGate"


def validate_install_dir(raw: str | Path | None, env: Mapping[str, str] | None = None) -> Path:
    if raw is None or str(raw).strip() == "":
        return default_install_dir(env)
    text = str(raw)
    if "\x00" in text or ".." in Path(text).parts:
        raise InstallerError("install dir must not contain '..' or control characters")
    path = Path(text)
    if not path.is_absolute():
        raise InstallerError("install dir must be an absolute path")
    path = path.resolve()
    if path == Path(path.anchor) or path == Path.home().resolve():
        raise InstallerError("install dir must be a dedicated folder, not a drive root or the home folder")
    return path


def validate_choices(mode: str, profile: str, redaction_mode: str, port: object) -> tuple[str, str, str, int]:
    if mode not in MODES:
        raise InstallerError(f"unknown mode {mode!r}; choose one of: {', '.join(MODES)}")
    if profile not in PROFILE_NAMES:
        raise InstallerError(f"unknown profile {profile!r}; choose one of: {', '.join(PROFILE_NAMES)}")
    if redaction_mode not in REDACTION_MODES:
        raise InstallerError(f"unknown redaction mode {redaction_mode!r}; choose one of: {', '.join(REDACTION_MODES)}")
    if isinstance(port, bool) or not isinstance(port, int) or not MIN_PORT <= port <= MAX_PORT:
        raise InstallerError(f"port must be an integer from {MIN_PORT} to {MAX_PORT}")
    return mode, profile, redaction_mode, port


def build_options(install_dir: str | Path | None, mode: str, profile: str, redaction_mode: str, port: object, autostart: bool,
                  env: Mapping[str, str] | None = None) -> InstallOptions:
    mode, profile, redaction_mode, number = validate_choices(mode, profile, redaction_mode, port)
    return InstallOptions(validate_install_dir(install_dir, env), mode, profile, redaction_mode, number, bool(autostart))


def source_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _program_files(root: Path) -> list[Path]:
    package = root / "veritas_gate"
    found = [p for p in sorted(package.rglob("*")) if p.is_file() and not (_SKIP_DIRS & set(p.parts)) and p.suffix not in _SKIP_SUFFIXES]
    pyw = root / "launch_veritas_gate.pyw"
    if not found or not pyw.is_file():
        raise InstallerError(f"program files not found under {root}")
    return [*found, pyw]


def _pythonw() -> str:
    exe = Path(sys.executable)
    candidate = exe.with_name("pythonw.exe")
    return str(candidate if candidate.is_file() else exe)


def autostart_command(options: InstallOptions) -> str:
    return f'"{_pythonw()}" "{options.app_dir / "launch_veritas_gate.pyw"}"'


def config_payload(options: InstallOptions) -> dict:
    return {"schema": CONFIG_SCHEMA, "version": __version__, "host": "127.0.0.1", "port": options.port, "mode": options.mode,
            "profile": options.profile, "redaction_mode": options.redaction_mode, "autostart": options.autostart}


def write_json_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scratch = path.with_name(path.name + ".tmp")
    scratch.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(scratch, path)


def _is_ours_or_empty(options: InstallOptions) -> bool:
    root = options.install_dir
    if not root.exists():
        return True
    if not root.is_dir():
        return False
    return options.manifest_path.is_file() or not any(root.iterdir())


def plan_install(options: InstallOptions, registry: RunKeyBackend | None = None, root: Path | None = None) -> dict:
    """What `--apply` would do. Reads only; writes nothing."""
    if not _is_ours_or_empty(options):
        raise InstallerError(f"{options.install_dir} exists and is not a VERITAS-GATE install; choose an empty folder")
    files = _program_files(root or source_root())
    existing = registry.get(RUN_VALUE_NAME) if (registry is not None and options.autostart) else None
    return {"action": "install", "install_dir": str(options.install_dir), "app_dir": str(options.app_dir), "data_dir": str(options.data_dir),
            "config": str(options.config_path), "files": len(files), "admin_required": False, "network": False,
            "settings": {"mode": options.mode, "profile": options.profile, "redaction_mode": options.redaction_mode, "port": options.port, "host": "127.0.0.1"},
            "autostart": {"enabled": options.autostart, "key": f"HKCU\\{RUN_KEY_PATH}\\{RUN_VALUE_NAME}" if options.autostart else None,
                          "replaces_existing": existing is not None},
            "upgrade": options.manifest_path.is_file()}


def apply_install(options: InstallOptions, registry: RunKeyBackend | None = None, root: Path | None = None) -> dict:
    result = plan_install(options, registry, root)
    base = root or source_root()
    written: list[str] = []
    for source in _program_files(base):
        relative = source.relative_to(base)
        target = options.app_dir / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        written.append(relative.as_posix())
    options.data_dir.mkdir(parents=True, exist_ok=True)
    write_json_atomic(options.config_path, config_payload(options))
    if options.autostart:
        if registry is None:
            raise InstallerError("autostart needs a registry backend")
        registry.set(RUN_VALUE_NAME, autostart_command(options))
    elif registry is not None and (registry.get(RUN_VALUE_NAME) or "").find(str(options.install_dir)) >= 0:
        registry.delete(RUN_VALUE_NAME)  # a previous --autostart of this same install is switched off again
    write_json_atomic(options.manifest_path, {"schema": CONFIG_SCHEMA, "version": __version__, "installed_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                              "files": sorted(written), "autostart": options.autostart})
    return {**result, "applied": True, "files_written": len(written)}


def _read_manifest(install_dir: Path) -> dict:
    path = install_dir / MANIFEST_NAME
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise InstallerError(f"{install_dir} is not a VERITAS-GATE install (no readable {MANIFEST_NAME})") from exc
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, list) or not all(isinstance(item, str) for item in files):
        raise InstallerError(f"{path} has an unexpected layout")
    for item in files:
        if ".." in Path(item).parts or Path(item).is_absolute():
            raise InstallerError(f"{path} lists an unsafe path")
    return data


def plan_uninstall(install_dir: Path, registry: RunKeyBackend | None = None, purge_data: bool = False) -> dict:
    manifest = _read_manifest(install_dir)
    data_dir = install_dir / "data"
    kept = sorted(p.name for p in data_dir.iterdir()) if (data_dir.is_dir() and not purge_data) else []
    run_value = registry.get(RUN_VALUE_NAME) if registry is not None else None
    return {"action": "uninstall", "install_dir": str(install_dir), "program_files": len(manifest["files"]), "purge_data": purge_data,
            "data_dir": str(data_dir), "data_preserved": [] if purge_data else kept, "data_deleted": sorted(p.name for p in data_dir.iterdir()) if (purge_data and data_dir.is_dir()) else [],
            "run_key_removed": bool(run_value and str(install_dir) in run_value)}


def apply_uninstall(install_dir: Path, registry: RunKeyBackend | None = None, purge_data: bool = False) -> dict:
    result = plan_uninstall(install_dir, registry, purge_data)
    manifest = _read_manifest(install_dir)
    app_dir = install_dir / "app"
    for relative in manifest["files"]:
        (app_dir / relative).unlink(missing_ok=True)
    for directory in sorted((p for p in app_dir.rglob("*") if p.is_dir()), key=lambda p: len(p.parts), reverse=True) if app_dir.is_dir() else []:
        if not any(directory.iterdir()):
            directory.rmdir()
    if app_dir.is_dir() and not any(app_dir.iterdir()):
        app_dir.rmdir()
    if registry is not None and result["run_key_removed"]:
        registry.delete(RUN_VALUE_NAME)
    (install_dir / CONFIG_NAME).unlink(missing_ok=True)
    (install_dir / MANIFEST_NAME).unlink(missing_ok=True)
    data_dir = install_dir / "data"
    if purge_data and data_dir.is_dir():
        shutil.rmtree(data_dir)
    if install_dir.is_dir() and not any(install_dir.iterdir()):
        install_dir.rmdir()
    return {**result, "applied": True}


def render_text(result: dict, *, dry_run: bool) -> str:
    head = "DRY RUN (nothing written, run again with --apply): " if dry_run else ""
    lines = [f"{head}{result['action']} -> {result['install_dir']}"]
    if result["action"] == "install":
        s = result["settings"]
        lines += [f"  program files : {result['files']} -> {result['app_dir']}", f"  data folder   : {result['data_dir']} (audit ledger and reports stay here)",
                  f"  settings      : mode={s['mode']} profile={s['profile']} redaction={s['redaction_mode']} listens on {s['host']}:{s['port']} only",
                  f"  autostart     : {'HKCU Run value ' + RUN_VALUE_NAME if result['autostart']['enabled'] else 'off'}", "  admin rights  : not needed, no network access"]
    else:
        lines += [f"  program files removed : {result['program_files']}", f"  autostart value       : {'removed' if result['run_key_removed'] else 'none'}"]
        if result["purge_data"]:
            lines.append(f"  DATA DELETED (--purge-data): {', '.join(result['data_deleted']) or 'nothing there'}")
        else:
            lines.append(f"  your data is KEPT: {', '.join(result['data_preserved']) or 'nothing there'} (delete only with --purge-data)")
    return "\n".join(lines)
