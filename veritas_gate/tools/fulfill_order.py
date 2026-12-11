"""Vendor-side offline license tool: `keygen` and `issue`. Pure standard library; nothing is sent anywhere.

    python -m veritas_gate.tools.fulfill_order keygen --out-dir D:\\vendor_keys
    python -m veritas_gate.tools.fulfill_order issue --key-path D:\\vendor_keys\\vg_private_<kid>.pem --org "Acme" --tier team --seats 25 --days 365 --order-id A-1001 --out-dir D:\\orders

The private key must live OUTSIDE this repository (and outside any git work tree): `--out-dir` of `keygen`, and `--key-path` and `--out-dir`
of `issue`, are refused deterministically when they resolve inside it. A refused run writes nothing and reads no key.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

from veritas_gate.licensing import offline_license as lic

EXIT_OK, EXIT_ERROR, EXIT_REFUSED = 0, 1, 2
REPO_ROOT = Path(__file__).resolve().parents[2]
_ORDER_ID = re.compile(r"^[A-Za-z0-9_-]{1,40}$")
SECONDS_PER_DAY = 86400


class RefusedError(ValueError):
    """The request would put key material inside the repository, or an argument is invalid. Nothing was written."""


def inside_repo(path: Path) -> bool:
    """True when the path is under this repository, or under any folder that is a git work tree (an ancestor holds `.git`)."""
    target = path.resolve()
    if target == REPO_ROOT or REPO_ROOT in target.parents:
        return True
    return any((parent / ".git").exists() for parent in (target, *target.parents))


def _require_outside(path: Path, what: str) -> Path:
    if inside_repo(path):
        raise RefusedError(f"{what} must be outside the repository and any git work tree")
    return path.resolve()


def _write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scratch = path.with_name(path.name + ".tmp")
    fd = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    os.replace(scratch, path)


def keygen(out_dir: Path) -> dict:
    out = _require_outside(out_dir, "--out-dir")
    d = int.from_bytes(os.urandom(48), "big") % (lic.N - 1) + 1
    public = lic.public_from_private(d)
    kid = lic.key_id(public)
    private_path, public_path = out / f"vg_private_{kid}.pem", out / f"vg_public_{kid}.pem"
    if private_path.exists() or public_path.exists():
        raise RefusedError("a key with this id already exists")
    _write_private(private_path, lic.private_key_pem(d))
    _write_private(public_path, lic.public_key_pem(public))
    return {"kid": kid, "private_key": str(private_path), "public_key": str(public_path),
            "note": "keep the private key offline; ship only the public key (license_pub.pem or EMBEDDED_PUBLIC_KEYS)"}


def activation_text(org: str, tier: str, seats: int, expires: str, token_file: str) -> str:
    return (f"=== VERITAS-GATE license / lisans ===\n\n[TR]\nKurum: {org}\nPlan: {tier} · {seats} koltuk · geçerlilik: {expires}\n"
            f"1. Bu e-postadaki `{token_file}` dosyasını `%USERPROFILE%\\.veritas_gate\\license.vg1` olarak kaydedin.\n"
            "2. Satıcının genel anahtarını (license_pub.pem) `%USERPROFILE%\\.veritas_gate\\license_pub.pem` olarak kaydedin.\n"
            "3. Doğrulayın: python -B -m veritas_gate license status\n"
            "Lisans çevrimdışı doğrulanır; internet gerekmez ve hiçbir veri gönderilmez.\n\n"
            f"[EN]\nOrganisation: {org}\nPlan: {tier} · {seats} seats · valid until: {expires}\n"
            f"1. Save the attached `{token_file}` as `%USERPROFILE%\\.veritas_gate\\license.vg1`.\n"
            "2. Save the vendor public key (license_pub.pem) as `%USERPROFILE%\\.veritas_gate\\license_pub.pem`.\n"
            "3. Verify: python -B -m veritas_gate license status\n"
            "The license is verified offline; no internet access is needed and no data is sent.\n")


def issue(key_path: Path, org: str, tier: str, seats: int, days: int | None, order_id: str, out_dir: Path, now: int | None = None) -> dict:
    key_file = _require_outside(key_path, "--key-path")
    out = _require_outside(out_dir, "--out-dir")
    if tier not in lic.TIERS:
        raise RefusedError(f"tier must be one of: {', '.join(lic.TIERS)}")
    if not _ORDER_ID.match(order_id):
        raise RefusedError("order id must be 1-40 characters of A-Z a-z 0-9 _ -")
    if not 1 <= len(org) <= lic.MAX_ORG_CHARS or any(ord(c) < 32 for c in org):
        raise RefusedError(f"org must be 1-{lic.MAX_ORG_CHARS} printable characters")
    if isinstance(seats, bool) or not 1 <= seats <= lic.MAX_SEATS:
        raise RefusedError(f"seats must be 1-{lic.MAX_SEATS}")
    if days is not None and not 1 <= days <= 3650:
        raise RefusedError("days must be 1-3650")
    try:
        d = lic.parse_private_pem(key_file.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise RefusedError("the private key could not be read as a P-256 SEC1 PEM") from exc
    public = lic.public_from_private(d)
    issued = int(time.time()) if now is None else now
    payload = {"v": 1, "product": lic.PRODUCT, "tier": tier, "kid": lic.key_id(public), "org": org, "seats": seats, "iat": issued,
               "exp": None if days is None else issued + days * SECONDS_PER_DAY}
    token = lic.sign_payload(d, payload)
    check = lic.verify_token(token, {payload["kid"]: public}, now=issued)
    if not check["valid"]:
        raise RefusedError(f"self-check failed: {check['code']}")
    expires = "never / süresiz" if days is None else time.strftime("%Y-%m-%d", time.gmtime(payload["exp"]))
    token_path, text_path = out / f"license_{order_id}.vg1", out / f"activation_{order_id}.txt"
    out.mkdir(parents=True, exist_ok=True)
    _write_private(token_path, token + "\n")
    _write_private(text_path, activation_text(org, tier, seats, expires, token_path.name))
    return {"order_id": order_id, "tier": tier, "seats": seats, "kid": payload["kid"], "expires": expires, "license_file": str(token_path),
            "activation_text": str(text_path), "self_check": check["code"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fulfill_order", description="VERITAS-GATE offline license fulfilment (vendor side)")
    sub = parser.add_subparsers(dest="command", required=True)
    kg = sub.add_parser("keygen", help="create a P-256 key pair OUTSIDE the repository")
    kg.add_argument("--out-dir", required=True)
    iss = sub.add_parser("issue", help="sign one customer license")
    iss.add_argument("--key-path", required=True)
    iss.add_argument("--org", required=True)
    iss.add_argument("--tier", required=True, choices=list(lic.TIERS))
    iss.add_argument("--seats", type=int, default=1)
    iss.add_argument("--days", type=int, default=365, help="validity in days")
    iss.add_argument("--order-id", required=True)
    iss.add_argument("--out-dir", required=True)
    args = parser.parse_args(argv)
    try:
        result = keygen(Path(args.out_dir)) if args.command == "keygen" else issue(Path(args.key_path), args.org, args.tier, args.seats, args.days, args.order_id, Path(args.out_dir))
    except RefusedError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    except OSError as exc:
        print(f"error: {exc.strerror or 'OS error'}", file=sys.stderr)
        return EXIT_ERROR
    print(json.dumps(result, ensure_ascii=False))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
