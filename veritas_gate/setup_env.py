"""One-command, reversible per-user environment setup: point OpenAI/Anthropic clients at the local gate.

Only two user-level variables are ever read, written or deleted: OPENAI_BASE_URL and ANTHROPIC_BASE_URL (HKCU\\Environment, no admin).
No API key or any other variable is touched. Default is a dry run; `--apply` snapshots the previous values atomically to a JSON backup,
`--revert` restores them exactly (a variable that did not exist is deleted again). The registry sits behind `EnvBackend`, so tests never
touch the real one.
"""
from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

GATE_PORT = 8787
TARGETS: dict[str, str] = {
    "OPENAI_BASE_URL": f"http://127.0.0.1:{GATE_PORT}/v1",
    "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{GATE_PORT}",
}
REG_SZ = 1
BACKUP_VERSION = 1


class SetupError(ValueError):
    """The requested change cannot be made safely; nothing was written."""


@dataclass(frozen=True)
class EnvValue:
    value: str
    kind: int = REG_SZ  # registry value type, kept so a restore writes back the same type


class EnvBackend(Protocol):
    def get(self, name: str) -> EnvValue | None: ...

    def set(self, name: str, value: EnvValue) -> None: ...

    def delete(self, name: str) -> None: ...

    def notify(self) -> None: ...


class WindowsUserEnv:
    """HKCU\\Environment through winreg. Never opens HKLM."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OSError("setup-env needs Windows")

    def get(self, name: str) -> EnvValue | None:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as key:
            try:
                value, kind = winreg.QueryValueEx(key, name)
            except FileNotFoundError:
                return None
        return EnvValue(str(value), int(kind))

    def set(self, name: str, value: EnvValue) -> None:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, name, 0, value.kind, value.value)

    def delete(self, name: str) -> None:
        import winreg

        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as key:
            try:
                winreg.DeleteValue(key, name)
            except FileNotFoundError:
                pass

    def notify(self) -> None:
        """Tell running programs the environment changed (best effort; new terminals pick it up regardless)."""
        import ctypes

        result = ctypes.c_size_t()
        ctypes.windll.user32.SendMessageTimeoutW(0xFFFF, 0x001A, 0, "Environment", 0x2, 2000, ctypes.byref(result))  # HWND_BROADCAST, WM_SETTINGCHANGE, SMTO_ABORTIFHUNG


def default_backup_path() -> Path:
    return Path.home() / ".veritas_gate" / "env_backup.json"


def _snapshot(backend: EnvBackend) -> dict[str, dict | None]:
    out: dict[str, dict | None] = {}
    for name in TARGETS:
        current = backend.get(name)
        out[name] = None if current is None else {"value": current.value, "kind": current.kind}
    return out


def _read_backup(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SetupError(f"backup file is unreadable: {path}") from exc
    keys = data.get("keys") if isinstance(data, dict) else None
    if not isinstance(keys, dict) or set(keys) != set(TARGETS):
        raise SetupError(f"backup file has an unexpected layout: {path}")
    return data


def _write_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scratch = path.with_name(path.name + ".tmp")
    scratch.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(scratch, path)


def plan(backend: EnvBackend, backup_path: Path, action: str) -> dict:
    """What `apply` / `revert` would do right now. Reads only the two target variables."""
    current = _snapshot(backend)
    backup = _read_backup(backup_path)
    steps = []
    if action == "revert":
        if backup is None:
            raise SetupError(f"nothing to revert: no backup at {backup_path}")
        for name, original in backup["keys"].items():
            steps.append({"name": name, "do": "restore" if original else "delete", "from": (current[name] or {}).get("value"), "to": (original or {}).get("value")})
    else:
        for name, target in TARGETS.items():
            now = (current[name] or {}).get("value")
            if backup is not None and now not in (target, (backup["keys"][name] or {}).get("value")):
                raise SetupError(f"{name} changed since the backup was taken; run --revert first")
            steps.append({"name": name, "do": "unchanged" if now == target else "set", "from": now, "to": target})
    return {"action": action, "backup": str(backup_path), "backup_exists": backup is not None, "steps": steps}


def apply(backend: EnvBackend, backup_path: Path) -> dict:
    result = plan(backend, backup_path, "apply")
    if not result["backup_exists"]:
        _write_atomic(backup_path, {"version": BACKUP_VERSION, "created_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), "keys": _snapshot(backend)})
    for step in result["steps"]:
        if step["do"] == "set":
            kind = (backend.get(step["name"]) or EnvValue("")).kind
            backend.set(step["name"], EnvValue(step["to"], kind))
    backend.notify()
    return result


def revert(backend: EnvBackend, backup_path: Path) -> dict:
    result = plan(backend, backup_path, "revert")
    backup = _read_backup(backup_path)
    if backup is None:
        raise SetupError(f"nothing to revert: no backup at {backup_path}")
    for name, original in backup["keys"].items():
        if original is None:
            backend.delete(name)
        else:
            backend.set(name, EnvValue(str(original["value"]), int(original["kind"])))
    backend.notify()
    backup_path.unlink()
    return result


def render_text(result: dict, *, dry_run: bool) -> str:
    head = "DRY RUN (nothing written): " if dry_run else ""
    lines = [f"{head}{result['action']} - backup {result['backup']}"]
    for step in result["steps"]:
        lines.append(f"  {step['name']}: {step['do']}  {step['from'] or '(not set)'} -> {step['to'] or '(removed)'}")
    return "\n".join(lines)
