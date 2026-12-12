"""Detached P-256 signature over an `aegis.lock/1` seal: `aegis.lock.sig/1`. Pure standard library (our own P-256 verifier, no new dependency).

The keyless seal in the lock only detects change; anybody who edits the lock can re-seal it. A signature closes that gap:

    aegis.lock.sig/1 = {"alg": "ES256", "kid": <signer label [A-Za-z0-9._-]{1,64}>, "lock_schema": "aegis.lock/1", "schema": "aegis.lock.sig/1",
                        "seal": <the lock's seal>, "signature": <base64url, 64 bytes r||s>}
    signed message   = SHA-256 over b"aegis.lock.sig/1\n" + canonical JSON of {"kid", "lock_schema", "schema", "seal"} (sorted keys, compact, ASCII)

This is byte-for-byte what AEGIS-DETONATOR's sign-lock writes (checked live against aegis_detonator 1.6.1); the kid is a free signer label there, so the
key binding is the public key the verifier supplies, never the label.

`inspect_signed` returns what `aegis_seal.inspect_lock` returns, with one more outcome:

    VERIFIED_SIGNED  the lock is valid and the signature verifies under the supplied public key
    VERIFIED         the lock is valid and neither a signature nor a key was supplied (unchanged, fully backwards compatible)
    TAMPERED         a bad lock, or a signature that is missing when a key was supplied, unreadable, forged, made for another seal (a re-sealed lock), or
                     made by another key
    NOT_CONFIGURED   no lock path

It never writes, never returns a value from the files and never raises.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from veritas_gate.audit import aegis_seal
from veritas_gate.licensing import offline_license as lic

SIG_SCHEMA = "aegis.lock.sig/1"
MAX_SIG_BYTES = 64 * 1024
_KID = re.compile(r"[A-Za-z0-9._-]{1,64}")
_KEYS = {"alg", "kid", "lock_schema", "schema", "seal", "signature"}
_DOMAIN = b"aegis.lock.sig/1\n"


def message_for(kid: str, seal: str, lock_schema: str = aegis_seal.LOCK_SCHEMA) -> bytes:
    return _DOMAIN + lic.canonical({"kid": kid, "lock_schema": lock_schema, "schema": SIG_SCHEMA, "seal": seal})


def make_signature(private_scalar: int, seal: str, kid: str | None = None) -> dict:
    """Vendor side (used by tests and release tooling that holds the key offline): the aegis.lock.sig/1 document for one lock seal. kid defaults to the key id."""
    kid = kid or lic.key_id(lic.public_from_private(private_scalar))
    r, s = lic.ecdsa_sign(private_scalar, hashlib.sha256(message_for(kid, seal)).digest())
    return {"alg": "ES256", "kid": kid, "lock_schema": aegis_seal.LOCK_SCHEMA, "schema": SIG_SCHEMA, "seal": seal, "signature": lic.b64e(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}


def _tampered(base: dict) -> dict:
    return {**base, "status": "TAMPERED", "verdict": ""}


def _signature_ok(lock: dict, sig_path: Path, key_path: Path) -> str | None:
    """The signer's kid when the signature verifies for this lock, else None."""
    try:
        if sig_path.stat().st_size > MAX_SIG_BYTES:
            return None
        document = json.loads(sig_path.read_text(encoding="utf-8-sig"))
        public = lic.parse_public_pem(key_path.read_text(encoding="utf-8-sig"))
        raw = lic.b64d(document["signature"])
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return None
    if not isinstance(document, dict) or set(document) != _KEYS or document["schema"] != SIG_SCHEMA or document["alg"] != "ES256" or len(raw) != 64:
        return None
    kid, seal, lock_schema = document["kid"], document["seal"], document["lock_schema"]
    if not isinstance(kid, str) or not _KID.fullmatch(kid) or not isinstance(seal, str) or lock_schema != aegis_seal.LOCK_SCHEMA:
        return None
    if seal != lock["seal"]:  # a re-sealed or otherwise changed lock no longer matches the seal that was signed
        return None
    ok = lic.ecdsa_verify(public, hashlib.sha256(message_for(kid, seal, lock_schema)).digest(), int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    return kid if ok else None


def inspect_signed(lock_path: str | Path | None, sig_path: str | Path | None = None, pub_key_pem: str | Path | None = None) -> dict:
    """`aegis_seal.inspect_lock` plus the detached-signature check (see the module docstring). `pub_key_pem` is the path of a PUBLIC KEY PEM file."""
    base = aegis_seal.inspect_lock(lock_path)
    if base["status"] != "VERIFIED":
        return base
    if sig_path is None and pub_key_pem is None:
        return base
    if sig_path is None or pub_key_pem is None:
        return _tampered(base)  # a key without a signature (a stripped signature) or a signature without a key can never count as signed
    signer = _signature_ok({"seal": _full_seal(lock_path)}, Path(sig_path), Path(pub_key_pem))
    if signer is None:
        return _tampered(base)
    return {**base, "status": "VERIFIED_SIGNED", "kid": signer}


def _full_seal(lock_path: str | Path | None) -> str:
    """The lock's full seal (inspect_lock only keeps the first 12 characters)."""
    try:
        return str(json.loads(Path(str(lock_path)).read_text(encoding="utf-8-sig"))["seal"])
    except (OSError, ValueError, KeyError, TypeError):
        return ""


def verify_signed(lock_path: str | Path | None, sig_path: str | Path | None = None, pub_key_pem: str | Path | None = None) -> dict:
    """The four-key summary (`aegis_seal.verify_lock` shape) with the signed status."""
    return {key: value for key, value in inspect_signed(lock_path, sig_path, pub_key_pem).items() if key not in {"verdict", "kid"}}
