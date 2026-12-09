"""Active clipboard watchdog: a background loop that finds sensitive text on the clipboard the moment it is copied.

It sits on top of `clipboard_guard` (the Win32 backend) and `engine.tokenizer` (detection + tokens); no detection logic is copied here.
Three modes: AUDIT_ONLY (detect + ledger entry, clipboard untouched), AUTO_MASK (replace the clipboard with tokenized text, keep the real
values in an encrypted session vault, ledger entry) and ALERT_ONLY (detect + event list, nothing else).

Loop shield: the SHA-256 of the last text seen and of our own masked output are remembered. The same content is never processed twice, and
text that already carries our `«VG:...»` tokens is never wrapped again. The event ring keeps the last 50 events and never a raw value.
"""
from __future__ import annotations

import hashlib
import re
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

from veritas_gate.airlock import file_airlock
from veritas_gate.airlock.clipboard_guard import WindowsClipboard
from veritas_gate.airlock.vault_crypto import VaultError
from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.tokenizer import SessionVault, scan_text, tokenize_text

AUDIT_ONLY, AUTO_MASK, ALERT_ONLY = "AUDIT_ONLY", "AUTO_MASK", "ALERT_ONLY"
WATCH_MODES = (AUDIT_ONLY, AUTO_MASK, ALERT_ONLY)
RING_SIZE = 50
DEFAULT_INTERVAL_MS = 400
_OWN_TOKEN = re.compile(r"«VG:[A-Z0-9_]+:\d+»")


class ClipboardPort(Protocol):
    """What the watchdog needs from a clipboard. Tests inject an in-memory one; production uses the Windows adapter."""

    def read_text(self) -> str | None: ...

    def write_text(self, text: str) -> None: ...

    def purge_history(self) -> bool: ...


class WindowsClipboardPort:
    """Default adapter: the Win32 clipboard from `clipboard_guard`."""

    def __init__(self) -> None:
        self._board = WindowsClipboard()

    def read_text(self) -> str | None:
        return self._board.get_text()

    def write_text(self, text: str) -> None:
        self._board.set_text(text)

    def purge_history(self) -> bool:
        return self._board.clear_history()


@dataclass(frozen=True)
class WatchEvent:
    """One detection. Holds types and counts only: never a raw value."""

    at: str
    kinds: tuple[str, ...]
    count: int
    action: str
    session_id: str
    vault_saved: bool = False

    def as_dict(self) -> dict:
        return {"at": self.at, "kinds": list(self.kinds), "count": self.count, "action": self.action, "session_id": self.session_id, "vault_saved": self.vault_saved}


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ClipboardWatchdog:
    def __init__(self, port: ClipboardPort, *, mode: str = AUTO_MASK, ledger: Ledger | None = None, vault: SessionVault | None = None,
                 vault_dir: Path | None = None, vault_scheme: str | None = None, vault_password: str | None = None,
                 interval_ms: int = DEFAULT_INTERVAL_MS) -> None:
        if mode not in WATCH_MODES:
            raise ValueError(f"mode must be one of {WATCH_MODES}")
        if interval_ms < 50:
            raise ValueError("interval_ms must be at least 50")
        self.port = port
        self._mode = mode
        self.ledger = ledger
        self.vault = vault or SessionVault()
        self.vault_dir = file_airlock.vault_dir(str(vault_dir) if vault_dir else None)
        self._scheme, self._password = vault_scheme, vault_password
        self.interval = interval_ms / 1000
        self._events: deque[WatchEvent] = deque(maxlen=RING_SIZE)
        self._total = 0
        self._last_hash: str | None = None  # what the clipboard held at the last look (raw text, or our masked text after we wrote it)
        self._own_hash: str | None = None  # the masked text we wrote ourselves
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.last_error: str | None = None

    # -- state ----------------------------------------------------------------------------------------------
    @property
    def mode(self) -> str:
        with self._lock:
            return self._mode

    def set_mode(self, mode: str) -> None:
        if mode not in WATCH_MODES:
            raise ValueError(f"mode must be one of {WATCH_MODES}")
        with self._lock:
            self._mode = mode

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def events(self) -> list[WatchEvent]:
        with self._lock:
            return list(self._events)

    def status(self) -> dict:
        with self._lock:
            recent = [event.as_dict() for event in list(self._events)[-10:]]
            return {"enabled": self.running, "mode": self._mode, "events_total": self._total, "events_kept": len(self._events), "recent": recent,
                    "session_id": self.vault.session_id, "last_error": self.last_error}

    # -- one tick -------------------------------------------------------------------------------------------
    def poll_once(self) -> WatchEvent | None:
        with self._lock:
            return self._poll_locked()

    def _poll_locked(self) -> WatchEvent | None:
        text = self.port.read_text()
        if not text:
            return None
        digest = _digest(text)
        if digest in (self._last_hash, self._own_hash):
            return None
        self._last_hash = digest
        if scan_text(_OWN_TOKEN.sub("", text)).counts == {}:
            return None  # nothing sensitive besides our own tokens
        found = scan_text(text)
        if not found.counts:
            return None
        mode, saved = self._mode, False
        if mode == AUTO_MASK:
            masked = tokenize_text(text, self.vault)
            saved = self._save_vault()
            self.port.write_text(masked.text)
            self._own_hash = self._last_hash = _digest(masked.text)
            self.port.purge_history()
        event = WatchEvent(datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), tuple(sorted(found.counts)), sum(found.counts.values()),
                           "MASKED" if mode == AUTO_MASK else ("AUDITED" if mode == AUDIT_ONLY else "ALERTED"), self.vault.session_id, saved)
        self._events.append(event)
        self._total += 1
        if self.ledger is not None and mode != ALERT_ONLY:
            self.ledger.append(session_id=self.vault.session_id, provider="clipboard", mode="REDACT_FORWARD" if mode == AUTO_MASK else "AUDIT_ONLY",
                               counts=found.counts, action="CLIPBOARD_MASKED" if mode == AUTO_MASK else "AUDITED")
        return event

    def _save_vault(self) -> bool:
        """Seal the session vault (real values) on disk. A failure never stops the masking: the clipboard is protected either way."""
        try:
            file_airlock.save_vault(self.vault, self.vault_dir, scheme=self._scheme, password=self._password)
        except (VaultError, OSError) as exc:
            self.last_error = f"vault not saved: {getattr(exc, 'code', type(exc).__name__)}"
            return False
        return True

    # -- lifecycle ------------------------------------------------------------------------------------------
    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, name="veritas-clipboard-watchdog", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=5)
        self._thread = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except (OSError, ValueError, sqlite3.Error) as exc:
                self.last_error = type(exc).__name__  # a busy clipboard or a ledger hiccup must not kill the watcher
            self._stop.wait(self.interval)

    def run_for(self, seconds: float) -> None:
        """Blocking loop for the CLI: poll until `seconds` pass (0 = until Ctrl+C)."""
        deadline = time.monotonic() + seconds if seconds else None
        try:
            while deadline is None or time.monotonic() < deadline:
                self.poll_once()
                time.sleep(self.interval)
        except KeyboardInterrupt:
            pass
