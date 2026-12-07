"""CVE-2026-30623: an MCP server entry is a command line, so a poisoned config can make the host run `cmd /c ...` or
`bash -c ...`. `mcp-wrap` therefore only starts an executable whose base name is on a short allow-list; shells are
refused unless the operator names them explicitly (`--allow-binary` or `allowed_binaries` in the policy file)."""
from __future__ import annotations

import re
from collections.abc import Iterable

DEFAULT_ALLOWED = frozenset({"npx", "uvx", "python", "python3", "node", "docker", "deno"})
SHELLS = frozenset({"cmd", "powershell", "pwsh", "bash", "sh", "zsh", "dash", "ksh", "csh", "fish", "wscript", "cscript", "mshta"})
_SUFFIX = re.compile(r"\.(?:exe|cmd|bat|com)$")
_PYTHON = re.compile(r"^python\d+(?:\.\d+)*$")


class LauncherRefused(ValueError):
    """The target command is not an allowed MCP launcher."""


def binary_name(executable: str) -> str:
    """Lower-case base name without directory, Windows extension or Python version suffix (python3.12.exe -> python3)."""
    name = _SUFFIX.sub("", re.split(r"[\\/]", executable.strip())[-1].lower())
    return "python3" if _PYTHON.match(name) else name


def check_launcher(command: list[str], extra_allowed: Iterable[str] = ()) -> str:
    """Returns the canonical binary name or raises LauncherRefused."""
    if not command or not command[0].strip():
        raise LauncherRefused("no command given")
    name = binary_name(command[0])
    extras = {binary_name(item) for item in extra_allowed}
    if name in extras:
        return name
    if name in SHELLS:
        raise LauncherRefused(f"{name!r} is a shell and is refused as an MCP launcher (CVE-2026-30623); allow it explicitly with --allow-binary {name}")
    if name not in DEFAULT_ALLOWED:
        allowed = ", ".join(sorted(DEFAULT_ALLOWED))
        raise LauncherRefused(f"{name!r} is not an allowed MCP launcher ({allowed}); allow it explicitly with --allow-binary {name}")
    return name
