"""Windows desktop launcher: starts the gate without a console window, guards against a second instance, opens the cockpit."""
from __future__ import annotations

import contextlib
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

from veritas_gate.audit import aegis_seal, shadow_report
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.installer import windows_installer as wi
from veritas_gate.policy.profiles import get_profile
from veritas_gate.proxy.llm_proxy import COCKPIT_MODES, COCKPIT_REDACTION, ProxyConfig, create_server, serve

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


# ---------------------------------------------------------------------------------------------- control-panel controller (no Tk here)
STATE_RUNNING, STATE_STOPPED, STATE_ERROR = "RUNNING", "STOPPED", "ERROR"
LOOPBACK = "127.0.0.1"
REPORT_NAME = "veritas_shadow_risk_report.html"
_ENV_KEEP = ("SYSTEMROOT", "SYSTEMDRIVE", "PATH", "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA", "APPDATA")  # no tokens, no API keys


class LauncherError(ValueError):
    """The request was refused or the proxy could not be started; the message holds no user data."""


class VeritasLauncherController:
    """Start / stop / query the local proxy and keep its settings. Pure stdlib, loopback only, never `shell=True`, testable without Tkinter."""

    def __init__(self, install_dir: Path | None = None, *, popen: Callable[..., subprocess.Popen] = subprocess.Popen, python: str | None = None,
                 start_timeout: float = 15.0) -> None:
        self.install_dir = Path(install_dir) if install_dir else self._default_dir()
        self._popen, self._python, self._timeout = popen, python or sys.executable, start_timeout
        self._proc: subprocess.Popen | None = None
        self._log = None
        self.last_error: str | None = None

    @staticmethod
    def _default_dir() -> Path:
        try:
            return wi.default_install_dir()
        except wi.InstallerError:
            return Path.home() / ".veritas_gate"

    @property
    def config_path(self) -> Path:
        return self.install_dir / wi.CONFIG_NAME

    @property
    def data_dir(self) -> Path:
        return self.install_dir / "data"

    @property
    def app_root(self) -> Path:
        installed = self.install_dir / "app"
        return installed if (installed / "veritas_gate").is_dir() else Path(__file__).resolve().parents[1]

    def load_config(self) -> dict:
        defaults = {"mode": "audit-only", "profile": "default", "redaction_mode": "mask", "port": wi.DEFAULT_PORT}
        try:
            stored = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return defaults
        merged = {**defaults, **{key: stored[key] for key in defaults if isinstance(stored, dict) and key in stored}}
        try:
            wi.validate_choices(merged["mode"], merged["profile"], merged["redaction_mode"], merged["port"])
        except wi.InstallerError:
            return defaults
        return merged

    def save_config(self, mode: str, profile: str, redaction_mode: str, port: int | None = None) -> dict:
        """Validate, then write config.json atomically (other keys of the file are kept). Raises LauncherError, writes nothing on refusal."""
        number = self.load_config()["port"] if port is None else port
        try:
            wi.validate_choices(mode, profile, redaction_mode, number)
        except wi.InstallerError as exc:
            raise LauncherError(str(exc)) from exc
        try:
            current = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            current = {}
        if not isinstance(current, dict):
            current = {}
        current.update({"schema": wi.CONFIG_SCHEMA, "host": LOOPBACK, "port": number, "mode": mode, "profile": profile, "redaction_mode": redaction_mode})
        wi.write_json_atomic(self.config_path, current)
        return self.load_config()

    def command(self) -> list[str]:
        cfg = self.load_config()
        return [self._python, "-B", "-m", "veritas_gate", "--ledger", str(self.data_dir / "ledger.db"), "serve", "--host", LOOPBACK, "--port", str(cfg["port"]),
                "--mode", cfg["mode"], "--profile", cfg["profile"], "--redaction-mode", cfg["redaction_mode"], "--audit-db", str(self.data_dir / "audit_ledger.db")]

    def _clean_env(self) -> dict[str, str]:
        env = {key: os.environ[key] for key in _ENV_KEEP if key in os.environ}
        env.update({"PYTHONPATH": str(self.app_root), "PYTHONIOENCODING": "utf-8", "PYTHONDONTWRITEBYTECODE": "1"})
        return env

    def status(self) -> str:
        if self._proc is None:
            return STATE_ERROR if self.last_error else STATE_STOPPED
        code = self._proc.poll()
        if code is None:
            return STATE_RUNNING
        self.last_error = f"the proxy exited with code {code}" if code != 0 else None
        self._release()
        return STATE_ERROR if self.last_error else STATE_STOPPED

    def _release(self) -> None:
        self._proc = None
        if self._log is not None:
            self._log.close()
            self._log = None

    def start(self) -> str:
        if self.status() == STATE_RUNNING:
            return STATE_RUNNING
        self.last_error = None
        port = self.load_config()["port"]
        if port_open(port, LOOPBACK):
            self.last_error = f"port {port} is already in use"
            raise LauncherError(self.last_error)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self._log = (self.data_dir / "serve.log").open("ab")
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        try:
            self._proc = self._popen(self.command(), shell=False, cwd=str(self.app_root), env=self._clean_env(), stdin=subprocess.DEVNULL,
                                     stdout=self._log, stderr=subprocess.STDOUT, creationflags=flags)
        except OSError as exc:
            self._release()
            self.last_error = f"the proxy could not be started: {exc.strerror or 'OS error'}"
            raise LauncherError(self.last_error) from exc
        deadline = time.monotonic() + self._timeout
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                break
            if port_open(port, LOOPBACK):
                return STATE_RUNNING
            time.sleep(0.1)
        state = self.status()
        if state == STATE_RUNNING:
            self.stop()
            self.last_error = "the proxy did not answer in time"
        raise LauncherError(self.last_error or "the proxy stopped right after starting")

    def stop(self) -> str:
        """Stops only the process this controller started."""
        proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        self.last_error = None
        self._release()
        return STATE_STOPPED

    def cockpit_url(self, host: str = LOOPBACK) -> str:
        if host != LOOPBACK:
            raise LauncherError("the cockpit is only reachable on 127.0.0.1")
        return f"http://{LOOPBACK}:{self.load_config()['port']}/"

    def open_cockpit(self, url: str | None = None, opener: Callable[[str], object] = webbrowser.open) -> str:
        target = url or self.cockpit_url()
        parts = urlsplit(target)
        if parts.scheme != "http" or parts.hostname != LOOPBACK or parts.username or parts.password:
            raise LauncherError("only a 127.0.0.1 cockpit address may be opened")
        opener(target)
        return target

    def generate_report(self, out_dir: Path, days: int = 7, now: datetime | None = None) -> Path:
        """One call: the sealed A4 shadow-AI risk report built from the counts in audit_ledger.db (no raw value exists there). `now` pins the report window (tests); default is the wall clock."""
        db = self.data_dir / "audit_ledger.db"
        if not db.is_file():
            raise LauncherError("no audit data yet: start the proxy in audit-only mode and use your AI tools first")
        if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 90:
            raise LauncherError("days must be a whole number from 1 to 90")
        target_dir = Path(out_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        out, _seal = shadow_report.build(db, target_dir / REPORT_NAME, days=days, now=now, supply_chain=aegis_seal.inspect_lock(None))
        return out


# ---------------------------------------------------------------------------------------------- web panel (no Tk: embeddable Python has none)
def load_panel_config(data_dir: Path) -> dict:
    """config.json of the web panel: mode, profile, redaction_mode and port only; anything invalid falls back to the safe default."""
    defaults = {"mode": "audit-only", "profile": "default", "redaction_mode": "mask", "port": DEFAULT_PORT}
    try:
        stored = json.loads((data_dir / wi.CONFIG_NAME).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return defaults
    merged = {**defaults, **{key: stored[key] for key in defaults if isinstance(stored, dict) and key in stored}}
    try:
        wi.validate_choices(merged["mode"], merged["profile"], merged["redaction_mode"], merged["port"])
    except wi.InstallerError:
        return defaults
    return merged


def _wait_healthy(url: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url + "api/health", timeout=2) as response:
                if response.status == 200:
                    return True
        except (urllib.error.URLError, OSError):
            time.sleep(0.1)
    return False


def run_web_panel(port: int | None, data_dir: Path, *, open_browser: bool = True, seconds: float = 0.0, stop: threading.Event | None = None,
                  opener: Callable[[str], object] = webbrowser.open, health_timeout: float = 10.0, out: Callable[[str], None] = print) -> int:
    """Start the headless loopback proxy, wait for /api/health, then open the web cockpit. Runs until Ctrl+C, `seconds`, or `stop`."""
    cfg = load_panel_config(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    profile = get_profile(cfg["profile"])
    audit_db = data_dir / "audit_ledger.db"
    sink = AuditSink(audit_db, None, enterprise_kinds=True, kinds=profile.kinds) if cfg["mode"] == "audit-only" else None
    config = ProxyConfig(host=LOOPBACK, port=cfg["port"] if port is None else port, mode=COCKPIT_MODES[cfg["mode"]], token_mode=COCKPIT_REDACTION[cfg["redaction_mode"]],
                         ledger_path=data_dir / "ledger.db", audit_sink=sink, profile=profile.name, audit_db_path=audit_db, config_path=data_dir / wi.CONFIG_NAME)
    try:
        server, _app = create_server(config)
    except OSError as exc:
        out(f"the web panel could not start: {exc.strerror or 'OS error'}")
        if sink is not None:
            sink.close()
        return 1
    url = f"http://{LOOPBACK}:{server.server_address[1]}/"
    worker = threading.Thread(target=server.serve_forever, name="veritas-web-panel", daemon=True)
    worker.start()
    try:
        if not _wait_healthy(url, health_timeout):
            out("the web panel did not become healthy in time")
            return 1
        out(f"READY {url}")
        if open_browser:
            opener(url)
        waiter = stop or threading.Event()
        with contextlib.suppress(KeyboardInterrupt):
            waiter.wait(seconds if seconds > 0 else None)
        return 0
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=5)
        if config.audit_sink is not None:
            config.audit_sink.close()
