"""Clipboard airlock: mask sensitive text on the Windows clipboard and restore it on the way back.

The backend is an interface, so every test runs against an in-memory clipboard. The Windows backend talks to Win32 via
ctypes and, when it writes real values back (unmask), marks them `CanIncludeInClipboardHistory = 0` and
`CanUploadToCloudClipboard = 0` so a restored secret never lands in Win+V history or the cloud clipboard.
"""
from __future__ import annotations

import ctypes
import subprocess
import sys
from ctypes import wintypes
from dataclasses import dataclass
from typing import Protocol

from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, tokenize_text

CF_UNICODETEXT = 13
GMEM_MOVEABLE = 0x0002


class ClipboardBackend(Protocol):
    name: str

    def get_text(self) -> str | None: ...

    def set_text(self, text: str, *, sensitive: bool = False) -> None: ...

    def clear_history(self) -> bool: ...


class WindowsClipboard:
    """Win32 clipboard through ctypes (no third-party package)."""

    name = "windows"

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OSError("WindowsClipboard needs Windows")
        self._user32 = ctypes.WinDLL("user32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        u, k = self._user32, self._kernel32
        u.OpenClipboard.argtypes, u.OpenClipboard.restype = [wintypes.HWND], wintypes.BOOL
        u.GetClipboardData.argtypes, u.GetClipboardData.restype = [wintypes.UINT], wintypes.HANDLE
        u.SetClipboardData.argtypes, u.SetClipboardData.restype = [wintypes.UINT, wintypes.HANDLE], wintypes.HANDLE
        u.RegisterClipboardFormatW.argtypes, u.RegisterClipboardFormatW.restype = [wintypes.LPCWSTR], wintypes.UINT
        u.EmptyClipboard.restype = wintypes.BOOL
        u.CloseClipboard.restype = wintypes.BOOL
        k.GlobalAlloc.argtypes, k.GlobalAlloc.restype = [wintypes.UINT, ctypes.c_size_t], wintypes.HGLOBAL
        k.GlobalLock.argtypes, k.GlobalLock.restype = [wintypes.HGLOBAL], wintypes.LPVOID
        k.GlobalUnlock.argtypes, k.GlobalUnlock.restype = [wintypes.HGLOBAL], wintypes.BOOL

    def _open(self) -> None:
        for _ in range(10):
            if self._user32.OpenClipboard(None):
                return
            ctypes.windll.kernel32.Sleep(20)
        raise OSError("clipboard is busy")

    def _alloc(self, data: bytes) -> int:
        handle = self._kernel32.GlobalAlloc(GMEM_MOVEABLE, len(data))
        if not handle:
            raise OSError("GlobalAlloc failed")
        pointer = self._kernel32.GlobalLock(handle)
        ctypes.memmove(pointer, data, len(data))
        self._kernel32.GlobalUnlock(handle)
        return handle

    def get_text(self) -> str | None:
        self._open()
        try:
            handle = self._user32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return None
            pointer = self._kernel32.GlobalLock(handle)
            try:
                return ctypes.wstring_at(pointer)
            finally:
                self._kernel32.GlobalUnlock(handle)
        finally:
            self._user32.CloseClipboard()

    def set_text(self, text: str, *, sensitive: bool = False) -> None:
        self._open()
        try:
            self._user32.EmptyClipboard()
            self._user32.SetClipboardData(CF_UNICODETEXT, self._alloc((text + "\0").encode("utf-16-le")))
            if sensitive:
                for fmt in ("CanIncludeInClipboardHistory", "CanUploadToCloudClipboard", "ExcludeClipboardContentFromMonitorProcessing"):
                    self._user32.SetClipboardData(self._user32.RegisterClipboardFormatW(fmt), self._alloc((0).to_bytes(4, "little")))
        finally:
            self._user32.CloseClipboard()

    def clear_history(self) -> bool:
        """Best effort: wipe Win+V history through the WinRT API (PowerShell, fixed argument list, no shell)."""
        command = "[Windows.ApplicationModel.DataTransfer.Clipboard,Windows.ApplicationModel.DataTransfer,ContentType=WindowsRuntime]::ClearHistory()"
        try:
            done = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command],
                                  capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.SubprocessError):
            return False
        return done.returncode == 0


@dataclass(frozen=True)
class ClipboardResult:
    changed: bool
    counts: dict[str, int]
    history_purged: bool = False


class ClipboardGuard:
    """Holds one vault for the whole session so a masked answer copied later restores to the original values."""

    def __init__(self, backend: ClipboardBackend, *, vault: SessionVault | None = None, ledger: Ledger | None = None) -> None:
        self.backend = backend
        self.vault = vault or SessionVault()
        self.ledger = ledger
        self._last_written: str | None = None  # what we put on the clipboard last, so the watch loop never re-processes its own output

    def _log(self, counts: dict[str, int], action: str) -> None:
        if self.ledger is not None:
            self.ledger.append(session_id=self.vault.session_id, provider="clipboard", mode="REDACT_FORWARD", counts=counts, action=action)

    def mask_clipboard(self, *, purge_history: bool = True) -> ClipboardResult:
        text = self.backend.get_text()
        if not text:
            return ClipboardResult(False, {})
        result = tokenize_text(text, self.vault)
        if not result.counts:
            return ClipboardResult(False, {})
        self.backend.set_text(result.text)
        self._last_written = result.text
        purged = self.backend.clear_history() if purge_history else False
        self._log(result.counts, "CLIPBOARD_MASKED")
        return ClipboardResult(True, result.counts, purged)

    def unmask_clipboard(self) -> ClipboardResult:
        text = self.backend.get_text()
        if not text or not any(token in text for token in self.vault.tokens):
            return ClipboardResult(False, {})
        restored = detokenize_text(text, self.vault)
        counts: dict[str, int] = {}
        for token in self.vault.tokens:
            if token in text:
                kind = self.vault.kind_of(token) or "APIKEY"
                counts[kind] = counts.get(kind, 0) + text.count(token)
        self.backend.set_text(restored, sensitive=True)
        self._last_written = restored
        self._log(counts, "CLIPBOARD_UNMASKED")
        return ClipboardResult(True, counts)

    def step(self) -> ClipboardResult:
        """One watch tick: restore if the clipboard carries our tokens, otherwise mask any sensitive text."""
        if self.backend.get_text() == self._last_written:
            return ClipboardResult(False, {})
        restored = self.unmask_clipboard()
        return restored if restored.changed else self.mask_clipboard()
