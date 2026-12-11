"""Vendor tool: embed the release PUBLIC key into `EMBEDDED_PUBLIC_KEYS` (never a private key).

    python -B -m veritas_gate.tools.embed_pubkey --pub-pem D:\\vendor_keys\\vg_public_<kid>.pem --kid <kid>            (dry run, the default)
    python -B -m veritas_gate.tools.embed_pubkey --pub-pem D:\\vendor_keys\\vg_public_<kid>.pem --kid <kid> --apply    (atomic write)

Refused with exit 2, writing nothing: a path inside this repository or a git work tree, a PEM that is (or contains) a private key,
anything that is not a valid NIST P-256 SPKI public key on the curve, or a --kid that is not the key's own id.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import sys
from pathlib import Path

from veritas_gate.licensing import offline_license as lic
from veritas_gate.tools.fulfill_order import RefusedError, inside_repo

EXIT_OK, EXIT_REFUSED = 0, 2
TARGET = Path(lic.__file__).resolve()
NAME = "EMBEDDED_PUBLIC_KEYS"
HEADER = f"{NAME}: dict[str, tuple[int, int]] = {{"
COMMENT = "  # kid -> (x, y), the vendor's release PUBLIC keys (never a private key)"


def read_public(path: Path) -> tuple[int, int]:
    if inside_repo(path):
        raise RefusedError("--pub-pem must be outside the repository and any git work tree")
    try:
        text = path.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise RefusedError("the PEM could not be read") from exc
    if "PRIVATE" in text.upper():
        raise RefusedError("a private key was given; only a PUBLIC KEY PEM is accepted")
    try:
        point = lic.parse_public_pem(text)
    except ValueError as exc:
        raise RefusedError("not a valid P-256 PUBLIC KEY PEM") from exc
    if not lic.on_curve(point):
        raise RefusedError("the point is not on the NIST P-256 curve")
    return point


def uncompressed_hex(point: tuple[int, int]) -> str:
    return "04" + point[0].to_bytes(32, "big").hex() + point[1].to_bytes(32, "big").hex()


def render_block(keys: dict[str, tuple[int, int]]) -> str:
    if not keys:
        return f"{HEADER}}}{COMMENT}\n"
    body = "".join(f'    "{kid}": (0x{x:064x}, 0x{y:064x}),\n' for kid, (x, y) in sorted(keys.items()))
    return f"{HEADER}{COMMENT}\n{body}}}\n"


def rewrite(source: str, kid: str, point: tuple[int, int]) -> str:
    """Replace the EMBEDDED_PUBLIC_KEYS assignment with one that also holds `kid`. A different key under the same kid is refused."""
    text = source.replace("\r\n", "\n")
    for node in ast.parse(text).body:
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == NAME:
            current = ast.literal_eval(node.value)
            if kid in current and current[kid] != point:
                raise RefusedError("this kid is already embedded with a different key")
            lines = text.split("\n")
            replaced = lines[: node.lineno - 1] + render_block({**current, kid: point}).rstrip("\n").split("\n") + lines[node.end_lineno:]
            out = "\n".join(replaced)
            return out.replace("\n", "\r\n") if "\r\n" in source else out
    raise RefusedError(f"{NAME} was not found in the target")


def run(pub_pem: Path, kid: str, apply: bool, target: Path = TARGET) -> dict:
    point = read_public(pub_pem)
    if lic.key_id(point) != kid:
        raise RefusedError("--kid does not match the key (expected the id printed by keygen)")
    original = target.read_bytes().decode("utf-8")
    updated = rewrite(original, kid, point)
    result = {"kid": kid, "uncompressed_hex": uncompressed_hex(point), "target": target.name, "changed": updated != original, "applied": False}
    if apply and updated != original:
        scratch = target.with_name(target.name + ".tmp")
        scratch.write_bytes(updated.encode("utf-8"))
        os.replace(scratch, target)
        result["applied"] = True
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="embed_pubkey", description="embed a vendor P-256 PUBLIC key (dry run unless --apply)")
    parser.add_argument("--pub-pem", required=True)
    parser.add_argument("--kid", required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="show what would change (default)")
    mode.add_argument("--apply", action="store_true", help="write the change atomically")
    parser.add_argument("--target", default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    try:
        result = run(Path(args.pub_pem), args.kid, args.apply, Path(args.target) if args.target else TARGET)
    except RefusedError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_REFUSED
    print(json.dumps(result, ensure_ascii=False))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
