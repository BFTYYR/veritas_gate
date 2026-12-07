"""Encrypted at-rest vault for the real values behind a masked file (pure standard library, no new dependency).

Two schemes, chosen when the vault is written and stored in the file:

* `win-dpapi-v1`   Windows DPAPI (`CryptProtectData`): the key belongs to the current Windows user profile. The vault metadata is
                   passed as DPAPI "entropy", so changing the session id, the dates or the scheme makes decryption fail.
* `pbkdf2-hmac-v1` Portable, password based: PBKDF2-HMAC-SHA256 (200 000 rounds, 16-byte random salt) derives an encryption key
                   and a separate MAC key; the stream cipher is SHA-256 in counter mode with a 16-byte random nonce; the tag is
                   HMAC-SHA256 over metadata + salt + nonce + ciphertext (Encrypt-then-MAC), compared with `hmac.compare_digest`.

The file holds only `scheme, session_id, created_at, expires_at, ciphertext_b64, mac_hex`: no plaintext value is ever on disk.
A vault past `expires_at` is refused with VAULT_EXPIRED and deleted; a modified one fails with VAULT_TAMPERED.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

SCHEME_DPAPI = "win-dpapi-v1"
SCHEME_PBKDF2 = "pbkdf2-hmac-v1"
SCHEMES = (SCHEME_DPAPI, SCHEME_PBKDF2)
PBKDF2_ROUNDS = 200_000  # veri-kaynagi: OWASP 2023 PBKDF2-HMAC-SHA256 onerisi 600k; 200k kasa dosyasi icin kullanici talebi olarak sabitlendi
DEFAULT_TTL_HOURS = 24
FIELDS = ("scheme", "session_id", "created_at", "expires_at", "ciphertext_b64", "mac_hex")
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class VaultError(ValueError):
    """A vault could not be written or opened. `code` is stable: VAULT_EXPIRED, VAULT_TAMPERED, VAULT_PASSWORD_REQUIRED, VAULT_UNSUPPORTED."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def default_scheme() -> str:
    return SCHEME_DPAPI if sys.platform == "win32" else SCHEME_PBKDF2


# -- Windows DPAPI -------------------------------------------------------------------------------------------
def _dpapi(data: bytes, entropy: bytes, protect: bool) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    def make(payload: bytes) -> tuple[Blob, ctypes.Array]:
        buffer = ctypes.create_string_buffer(payload, len(payload))
        return Blob(len(payload), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer

    crypt32, kernel32 = ctypes.WinDLL("crypt32", use_last_error=True), ctypes.WinDLL("kernel32", use_last_error=True)
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    function.argtypes = [ctypes.POINTER(Blob), wintypes.LPCWSTR if protect else ctypes.c_void_p, ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    function.restype = wintypes.BOOL
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    source, keep_source = make(data)
    secret, keep_secret = make(entropy)
    result = Blob()
    ok = function(ctypes.byref(source), None, ctypes.byref(secret), None, None, 0x1, ctypes.byref(result))  # CRYPTPROTECT_UI_FORBIDDEN
    del keep_source, keep_secret
    if not ok:
        raise VaultError("VAULT_TAMPERED" if not protect else "VAULT_UNSUPPORTED", f"DPAPI call failed (error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(result.pbData, result.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(result.pbData, ctypes.c_void_p))


def dpapi_protect(data: bytes, entropy: bytes = b"") -> bytes:
    if sys.platform != "win32":
        raise VaultError("VAULT_UNSUPPORTED", "Windows DPAPI is only available on Windows; use the password scheme")
    return _dpapi(data, entropy, True)


def dpapi_unprotect(data: bytes, entropy: bytes = b"") -> bytes:
    if sys.platform != "win32":
        raise VaultError("VAULT_UNSUPPORTED", "Windows DPAPI is only available on Windows; use the password scheme")
    return _dpapi(data, entropy, False)


# -- password scheme -----------------------------------------------------------------------------------------
def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    blocks = bytearray()
    counter = 0
    while len(blocks) < length:
        blocks += hashlib.sha256(key + nonce + counter.to_bytes(8, "big")).digest()
        counter += 1
    return bytes(blocks[:length])


def _xor(data: bytes, stream: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, stream, strict=True))


def _derive(password: str, salt: bytes) -> tuple[bytes, bytes]:
    material = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS, dklen=64)
    return material[:32], material[32:]


def _meta(scheme: str, session_id: str, created_at: str, expires_at: str) -> bytes:
    return json.dumps([scheme, session_id, created_at, expires_at], separators=(",", ":")).encode("utf-8")


# -- vault files ---------------------------------------------------------------------------------------------
def seal(plaintext: bytes, *, session_id: str, scheme: str | None = None, password: str | None = None, ttl_hours: int = DEFAULT_TTL_HOURS, now: datetime | None = None) -> dict:
    scheme = scheme or default_scheme()
    if scheme not in SCHEMES:
        raise VaultError("VAULT_UNSUPPORTED", f"scheme must be one of {', '.join(SCHEMES)}")
    if isinstance(ttl_hours, bool) or not isinstance(ttl_hours, int) or not 1 <= ttl_hours <= 24 * 365:
        raise VaultError("VAULT_UNSUPPORTED", "ttl_hours must be a whole number between 1 and 8760")
    moment = (now or datetime.now(UTC)).astimezone(UTC)
    created_at, expires_at = moment.strftime(_TIME_FORMAT), (moment + timedelta(hours=ttl_hours)).strftime(_TIME_FORMAT)
    meta = _meta(scheme, session_id, created_at, expires_at)
    if scheme == SCHEME_DPAPI:
        blob = dpapi_protect(plaintext, hashlib.sha256(meta).digest())
        mac = hashlib.sha256(meta + blob).hexdigest()  # integrity of the container; DPAPI itself authenticates the content
    else:
        if not password:
            raise VaultError("VAULT_PASSWORD_REQUIRED", "the password scheme needs a password (env VERITAS_VAULT_PASSWORD)")
        salt, nonce = secrets.token_bytes(16), secrets.token_bytes(16)
        enc_key, mac_key = _derive(password, salt)
        body = salt + nonce + _xor(plaintext, _keystream(enc_key, nonce, len(plaintext)))
        blob = body
        mac = hmac.new(mac_key, meta + body, hashlib.sha256).hexdigest()
    return {"scheme": scheme, "session_id": session_id, "created_at": created_at, "expires_at": expires_at, "ciphertext_b64": base64.b64encode(blob).decode("ascii"), "mac_hex": mac}


def is_expired(envelope: dict, now: datetime | None = None) -> bool:
    try:
        expires = datetime.strptime(str(envelope["expires_at"]), _TIME_FORMAT).replace(tzinfo=UTC)
    except (KeyError, ValueError) as exc:
        raise VaultError("VAULT_TAMPERED", "the vault has no valid expiry") from exc
    return (now or datetime.now(UTC)) >= expires


def open_envelope(envelope: dict, *, password: str | None = None, now: datetime | None = None) -> bytes:
    if not isinstance(envelope, dict) or set(envelope) != set(FIELDS) or not all(isinstance(envelope[f], str) for f in FIELDS):
        raise VaultError("VAULT_TAMPERED", "unexpected vault layout")
    if is_expired(envelope, now):
        raise VaultError("VAULT_EXPIRED", "the vault is past its expiry")
    scheme = envelope["scheme"]
    meta = _meta(scheme, envelope["session_id"], envelope["created_at"], envelope["expires_at"])
    try:
        blob = base64.b64decode(envelope["ciphertext_b64"], validate=True)
    except ValueError as exc:
        raise VaultError("VAULT_TAMPERED", "ciphertext is not valid base64") from exc
    if scheme == SCHEME_DPAPI:
        if not hmac.compare_digest(hashlib.sha256(meta + blob).hexdigest(), envelope["mac_hex"]):
            raise VaultError("VAULT_TAMPERED", "the vault was modified")
        return dpapi_unprotect(blob, hashlib.sha256(meta).digest())
    if scheme == SCHEME_PBKDF2:
        if not password:
            raise VaultError("VAULT_PASSWORD_REQUIRED", "this vault needs its password (env VERITAS_VAULT_PASSWORD)")
        if len(blob) < 32:
            raise VaultError("VAULT_TAMPERED", "ciphertext is too short")
        salt, nonce, ciphertext = blob[:16], blob[16:32], blob[32:]
        enc_key, mac_key = _derive(password, salt)
        if not hmac.compare_digest(hmac.new(mac_key, meta + blob, hashlib.sha256).hexdigest(), envelope["mac_hex"]):
            raise VaultError("VAULT_TAMPERED", "wrong password or the vault was modified")
        return _xor(ciphertext, _keystream(enc_key, nonce, len(ciphertext)))
    raise VaultError("VAULT_UNSUPPORTED", f"unknown scheme {scheme!r}")


def write_vault_file(path: Path, envelope: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(envelope, handle)


def read_vault_file(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise VaultError("VAULT_TAMPERED", "the vault file cannot be read") from exc


def purge(directory: Path, *, expired_only: bool = False, now: datetime | None = None) -> dict[str, int]:
    """Delete vault files (all, or only the expired ones). Unreadable files count as expired: nothing can open them anyway."""
    removed = kept = 0
    for path in sorted(directory.glob("*.json")) if directory.is_dir() else []:
        try:
            gone = not expired_only or is_expired(read_vault_file(path), now)
        except VaultError:
            gone = True
        if gone:
            path.unlink()
            removed += 1
        else:
            kept += 1
    return {"removed": removed, "kept": kept}
