"""Windows desktop launcher: starts the gate without a console window, guards against a second instance, opens the cockpit."""
from __future__ import annotations

import os
import socket
import sys
import webbrowser
from collections.abc import Callable
from pathlib import Path

from veritas_gate.proxy.llm_proxy import ProxyConfig, serve

DEFAULT_PORT = 8787
PID_FILE = Path.home() / ".veritas_gate" / "veritas_gate.pid"


def pid_alive(pid: int) -> bool:
    """True when a process with this id exists. (os.kill(pid, 0) would terminate it on Windows, so ask the OS instead.)"""
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes

        process_query_limited, still_active = 0x1000, 259  # veri-kaynagi: Win32 sabitleri (PROCESS_QUERY_LIMITED_INFORMATION, STILL_ACTIVE)
        handle = ctypes.windll.kernel32.OpenProcess(process_query_limited, False, pid)
        if not handle:
            return False
        try:
            code = ctypes.c_ulong()
            return bool(ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))) and code.value == still_active
        finally:
            ctypes.windll.kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def port_open(port: int, host: str = "127.0.0.1") -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.5)
        return probe.connect_ex((host, port)) == 0


def running_instance(pid_path: Path, port: int) -> int | None:
    """The pid of a live gate (pid file names a live process AND the port answers), else None; stale pid files are removed."""
    try:
        pid = int(pid_path.read_text(encoding="utf-8").strip())
    except (OSError, ValueError):
        return None
    if pid_alive(pid) and port_open(port):
        return pid
    pid_path.unlink(missing_ok=True)
    return None


def _ensure_streams(log_path: Path) -> None:
    """pythonw.exe has no stdout/stderr; give prints somewhere to go instead of crashing."""
    if sys.stdout is None or sys.stderr is None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        stream = log_path.open("a", encoding="utf-8")
        sys.stdout = sys.stdout or stream
        sys.stderr = sys.stderr or stream


def main(port: int = DEFAULT_PORT, *, pid_path: Path = PID_FILE, open_browser: Callable[[str], object] = webbrowser.open,
         serve_fn: Callable[[ProxyConfig], None] = serve) -> int:
    url = f"http://127.0.0.1:{port}/"
    existing = running_instance(pid_path, port)
    if existing is not None:
        open_browser(url)
        return 0
    _ensure_streams(pid_path.parent / "launcher.log")
    pid_path.parent.mkdir(parents=True, exist_ok=True)
    scratch = pid_path.with_suffix(".tmp")
    scratch.write_text(str(os.getpid()), encoding="utf-8")
    os.replace(scratch, pid_path)
    open_browser(url)
    try:
        serve_fn(ProxyConfig(port=port, ledger_path=None))
    finally:
        pid_path.unlink(missing_ok=True)
    return 0
