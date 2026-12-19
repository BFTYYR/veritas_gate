"""Offline commercial licenses: `VG1.<base64url(canonical JSON)>.<base64url(64-byte r||s)>`, ECDSA P-256 / SHA-256, pure standard library.

The signature covers the ASCII text `VG1.<payload b64>`. The verifier needs only the vendor PUBLIC key; no network, no server, no
dependency. The vendor private key is never part of this repository: `keygen` and `issue` (see veritas_gate/tools/fulfill_order.py)
refuse any path inside it. Every failure is one of the fixed codes in CODES, never a traceback, and never echoes the token.

Tiers: pilot = audit-only + A4 report, team = pilot + fpe + the four sector profiles + pack, enterprise = team + export-siem + aegis-seal
+ unlimited seats.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import secrets
import time
from pathlib import Path

PREFIX = "VG1"
PRODUCT = "veritas-gate"
TIERS = ("pilot", "team", "enterprise")
PAYLOAD_KEYS = frozenset({"v", "product", "tier", "kid", "org", "seats", "iat", "exp"})
CODES = ("VALID", "MALFORMED", "BAD_BASE64", "BAD_SIGNATURE_LENGTH", "BAD_KEY", "BAD_SIGNATURE", "BAD_PAYLOAD", "WRONG_PRODUCT", "WRONG_KID", "BAD_TIER",
         "FUTURE_IAT", "EXPIRED", "NO_KEY")
TIER_FEATURES: dict[str, frozenset[str]] = {
    "pilot": frozenset({"audit-only", "a4-report"}),
    "team": frozenset({"audit-only", "a4-report", "enforce", "fpe", "profiles", "pack"}),
    "enterprise": frozenset({"audit-only", "a4-report", "enforce", "fpe", "profiles", "pack", "export-siem", "aegis-seal"}),
}
MAX_TOKEN_CHARS = 4096
MAX_ORG_CHARS = 120
MAX_SEATS = 1_000_000
MAX_CLOCK_SKEW_SECONDS = 300
PUBKEY_ENV = "VERITAS_LICENSE_PUBKEY"
EMBEDDED_PUBLIC_KEYS: dict[str, tuple[int, int]] = {  # kid -> (x, y), the vendor's release PUBLIC keys (never a private key)
    "a11dd14ce5c52789": (0x7585de5d86984f3b4b331df3089fd273ad94018f3af84fbb7404a204ca03c4e8, 0x079531f08e0bfa3833eb0e982d2b97e04e98bf3741d68313f5b028e6a9831b43),
}

# NIST P-256 (FIPS 186-4 / SEC 2 secp256r1)
P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
Point = tuple[int, int] | None


def on_curve(point: tuple[int, int]) -> bool:
    x, y = point
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def _add(p: Point, q: Point) -> Point:
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % P == 0:
            return None
        slope = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else:
        slope = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (slope * slope - p[0] - q[0]) % P
    return x, (slope * (p[0] - x) - p[1]) % P


def multiply(k: int, point: Point) -> Point:
    result: Point = None
    addend = point
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _add(addend, addend)
        k >>= 1
    return result


G: tuple[int, int] = (GX, GY)


def public_from_private(d: int) -> tuple[int, int]:
    if not 1 <= d < N:
        raise ValueError("private scalar out of range")
    point = multiply(d, G)
    assert point is not None
    return point


def ecdsa_verify(public: tuple[int, int], digest: bytes, r: int, s: int) -> bool:
    """FIPS 186-4 ECDSA verification. False for r or s outside [1, n-1], a key off the curve, or any mismatch."""
    if not (1 <= r < N and 1 <= s < N) or not on_curve(public):
        return False
    e = int.from_bytes(digest, "big") % N if len(digest) <= 32 else int.from_bytes(digest[:32], "big") % N
    w = pow(s, -1, N)
    point = _add(multiply(e * w % N, G), multiply(r * w % N, public))
    return point is not None and point[0] % N == r


def ecdsa_sign(d: int, digest: bytes) -> tuple[int, int]:
    e = int.from_bytes(digest, "big") % N
    while True:
        k = secrets.randbelow(N - 1) + 1
        point = multiply(k, G)
        assert point is not None
        r = point[0] % N
        s = pow(k, -1, N) * (e + r * d) % N
        if r and s:
            return r, s


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(text: str) -> bytes:
    if not text or any(c not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" for c in text):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def canonical(payload: dict) -> bytes:
    return json.dumps(payload, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def key_id(public: tuple[int, int]) -> str:
    return hashlib.sha256(b"\x04" + public[0].to_bytes(32, "big") + public[1].to_bytes(32, "big")).hexdigest()[:16]


def sign_payload(d: int, payload: dict) -> str:
    body = f"{PREFIX}.{b64e(canonical(payload))}"
    r, s = ecdsa_sign(d, hashlib.sha256(body.encode("ascii")).digest())
    return f"{body}.{b64e(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def _result(code: str, payload: dict | None = None) -> dict:
    return {"valid": code == "VALID", "code": code, "payload": payload if code == "VALID" else None}


def _payload_shape(payload: object, raw: bytes) -> bool:
    if not isinstance(payload, dict) or set(payload) != PAYLOAD_KEYS or canonical(payload) != raw or payload["v"] != 1:
        return False
    seats, iat, exp = payload["seats"], payload["iat"], payload["exp"]
    ints_ok = all(isinstance(x, int) and not isinstance(x, bool) for x in (seats, iat)) and (exp is None or (isinstance(exp, int) and not isinstance(exp, bool)))
    texts_ok = (
        all(isinstance(payload[k], str) and payload[k] and not any(ch in payload[k] for ch in "\x00\r\n") for k in ("product", "tier", "kid", "org"))
        and len(payload["org"]) <= MAX_ORG_CHARS
    )
    return ints_ok and texts_ok and 1 <= seats <= MAX_SEATS and iat >= 0 and (exp is None or (exp > 0 and exp > iat))


def verify_token(token: object, public_keys: dict[str, tuple[int, int]] | None = None, now: int | None = None) -> dict:
    """{"valid", "code", "payload"}; payload only when valid. `public_keys` maps kid -> (x, y)."""
    keys = public_keys if public_keys is not None else EMBEDDED_PUBLIC_KEYS
    if not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS:
        return _result("MALFORMED")
    parts = token.strip().split(".")
    if len(parts) != 3 or parts[0] != PREFIX:
        return _result("MALFORMED")
    try:
        raw, sig = b64d(parts[1]), b64d(parts[2])
    except (ValueError, binascii.Error):
        return _result("BAD_BASE64")
    if len(sig) != 64:
        return _result("BAD_SIGNATURE_LENGTH")
    if not keys:
        return _result("NO_KEY")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        payload = None
    digest = hashlib.sha256(f"{PREFIX}.{parts[1]}".encode("ascii")).digest()
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    kid = payload.get("kid") if isinstance(payload, dict) else None
    candidates = [keys[kid]] if isinstance(kid, str) and kid in keys else ([] if isinstance(kid, str) else list(keys.values()))
    if isinstance(kid, str) and not candidates:
        # the signature of an unknown key id cannot be checked: say so only after trying every key, so the code never depends on the claimed kid alone
        candidates = list(keys.values())
    if any(not on_curve(c) for c in candidates):
        return _result("BAD_KEY")
    matched = next((c for c in candidates if ecdsa_verify(c, digest, r, s)), None)
    if matched is None:
        return _result("BAD_SIGNATURE")
    if not _payload_shape(payload, raw):
        return _result("BAD_PAYLOAD")
    assert isinstance(payload, dict)
    if payload["product"] != PRODUCT:
        return _result("WRONG_PRODUCT")
    if key_id(matched) != payload["kid"] or payload["kid"] not in keys:
        return _result("WRONG_KID")
    if payload["tier"] not in TIERS:
        return _result("BAD_TIER")
    moment = int(time.time()) if now is None else now
    if payload["iat"] > moment + MAX_CLOCK_SKEW_SECONDS:
        return _result("FUTURE_IAT")
    if payload["exp"] is not None and payload["exp"] < moment:
        return _result("EXPIRED")
    return _result("VALID", payload)


# ------------------------------------------------------------------------------------------------ minimal DER / PEM for P-256 keys
OID_EC_PUBLIC_KEY = bytes.fromhex("2a8648ce3d0201")
OID_PRIME256V1 = bytes.fromhex("2a8648ce3d030107")
_PRIV_LABEL = "EC PRIVATE " + "KEY"
_PUB_LABEL = "PUBLIC " + "KEY"


def _tlv(tag: int, value: bytes) -> bytes:
    size = len(value)
    head = bytes([size]) if size < 128 else bytes([0x81, size]) if size < 256 else bytes([0x82, size >> 8, size & 0xFF])
    return bytes([tag]) + head + value


def _read(data: bytes, pos: int) -> tuple[int, bytes, int]:
    tag, first = data[pos], data[pos + 1]
    pos += 2
    size = first
    if first & 0x80:
        count = first & 0x7F
        if not 1 <= count <= 2:
            raise ValueError("bad DER length")
        size = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    if pos + size > len(data):
        raise ValueError("truncated DER")
    return tag, data[pos:pos + size], pos + size


def _children(value: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(value):
        tag, body, pos = _read(value, pos)
        out.append((tag, body))
    return out


def _pem(label: str, der: bytes) -> str:
    body = base64.b64encode(der).decode("ascii")
    return f"-----BEGIN {label}-----\n" + "\n".join(body[i:i + 64] for i in range(0, len(body), 64)) + f"\n-----END {label}-----\n"


def _unpem(text: str, label: str) -> bytes:
    lines = [line.strip() for line in text.strip().splitlines()]
    if len(lines) < 3 or lines[0] != f"-----BEGIN {label}-----" or lines[-1] != f"-----END {label}-----":
        raise ValueError("not the expected PEM block")
    return base64.b64decode("".join(lines[1:-1]), validate=True)


def private_key_pem(d: int) -> str:
    x, y = public_from_private(d)
    inner = _tlv(0x02, b"\x01") + _tlv(0x04, d.to_bytes(32, "big")) + _tlv(0xA0, _tlv(0x06, OID_PRIME256V1)) + _tlv(0xA1, _tlv(0x03, b"\x00\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")))
    return _pem(_PRIV_LABEL, _tlv(0x30, inner))


def public_key_pem(public: tuple[int, int]) -> str:
    algorithm = _tlv(0x30, _tlv(0x06, OID_EC_PUBLIC_KEY) + _tlv(0x06, OID_PRIME256V1))
    return _pem(_PUB_LABEL, _tlv(0x30, algorithm + _tlv(0x03, b"\x00\x04" + public[0].to_bytes(32, "big") + public[1].to_bytes(32, "big"))))


def parse_private_pem(text: str) -> int:
    tag, body, _ = _read(_unpem(text, _PRIV_LABEL), 0)
    items = _children(body)
    if tag != 0x30 or len(items) < 2 or items[0] != (0x02, b"\x01") or items[1][0] != 0x04 or len(items[1][1]) != 32:
        raise ValueError("not a P-256 SEC1 private key")
    d = int.from_bytes(items[1][1], "big")
    public_from_private(d)
    return d


def parse_public_pem(text: str) -> tuple[int, int]:
    tag, body, _ = _read(_unpem(text, _PUB_LABEL), 0)
    items = _children(body)
    if tag != 0x30 or len(items) != 2 or items[0][0] != 0x30 or items[1][0] != 0x03:
        raise ValueError("not a SubjectPublicKeyInfo")
    algorithm = _children(items[0][1])
    if [oid for _t, oid in algorithm] != [OID_EC_PUBLIC_KEY, OID_PRIME256V1]:
        raise ValueError("not a P-256 public key")
    bits = items[1][1]
    if len(bits) != 66 or bits[0] != 0 or bits[1] != 4:
        raise ValueError("not an uncompressed P-256 point")
    point = (int.from_bytes(bits[2:34], "big"), int.from_bytes(bits[34:], "big"))
    if not on_curve(point):
        raise ValueError("point is not on the P-256 curve")
    return point


def parse_public_pems(text: str) -> list[tuple[int, int]]:
    """Parse one or more concatenated P-256 SubjectPublicKeyInfo PEM blocks (supports seamless key rotation)."""
    begin = f"-----BEGIN {_PUB_LABEL}-----"
    end = f"-----END {_PUB_LABEL}-----"
    blocks: list[tuple[int, int]] = []
    cursor = 0
    while True:
        start = text.find(begin, cursor)
        if start < 0:
            break
        finish = text.find(end, start)
        if finish < 0:
            raise ValueError("unterminated PEM block")
        block = text[start:finish + len(end)]
        blocks.append(parse_public_pem(block))
        cursor = finish + len(end)
    if not blocks:
        raise ValueError("no P-256 public key PEM block found")
    return blocks


# ------------------------------------------------------------------------------------------------ key and license lookup
def default_license_path() -> Path:
    return Path.home() / ".veritas_gate" / "license.vg1"


def default_pubkey_path() -> Path:
    return Path.home() / ".veritas_gate" / "license_pub.pem"


def load_public_keys(explicit: str | None = None, env: dict[str, str] | None = None) -> dict[str, tuple[int, int]]:
    """kid -> (x, y) from --pub-key, else $VERITAS_LICENSE_PUBKEY, else ~/.veritas_gate/license_pub.pem, plus the embedded vendor keys."""
    keys = dict(EMBEDDED_PUBLIC_KEYS)
    source = explicit or (env if env is not None else os.environ).get(PUBKEY_ENV)
    path = Path(source) if source else default_pubkey_path()
    try:
        if path.is_file():
            for point in parse_public_pems(path.read_text(encoding="utf-8-sig")):
                keys[key_id(point)] = point
    except (OSError, ValueError):
        if explicit:
            raise
    return keys


def read_token(token_or_path: str) -> str:
    """The argument is a token or the path of a file that holds one (BOM and trailing newline tolerated)."""
    text = token_or_path.strip()
    if text.startswith(PREFIX + ".") or "\x00" in text:
        return text
    try:
        path = Path(text)
        if len(text) < 1024 and path.is_file():
            return path.read_text(encoding="utf-8-sig").strip()
    except (OSError, ValueError):
        pass
    return text


def status_summary(result: dict) -> dict:
    """What may be shown or bundled: validity, code, tier, expiry, seats. Never the token, the org name or the key."""
    payload = result["payload"] or {}
    return {"valid": result["valid"], "code": result["code"], "tier": payload.get("tier"), "exp": payload.get("exp"), "seats": payload.get("seats"),
            "features": sorted(TIER_FEATURES.get(payload.get("tier", ""), ()))}


def check_features(result: dict, needed: set[str]) -> str | None:
    """None when the license covers every needed feature, else a one-line refusal (no token or key in it)."""
    if not result["valid"]:
        return f"license refused: {result['code']}"
    tier = result["payload"]["tier"]
    missing = sorted(needed - TIER_FEATURES[tier])
    return f"license tier '{tier}' does not include: {', '.join(missing)}" if missing else None
