"""Read-only release preflight checker for VERITAS-GATE (pure Python 3.12 stdlib).

Checks LICENSE, zero runtime dependencies, version parity, absence of personal PII /
secrets / launch placeholders / hardcoded user paths, and whether EMBEDDED_PUBLIC_KEYS
has been populated before tagging/publishing.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
import tomllib
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]

_TEXT_EXTS = {".py", ".md", ".toml", ".txt", ".html", ".css", ".js", ".yml", ".yaml", ".json", ".bat", ".ps1"}
_SCAN_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("personal_email", re.compile("behlul" + "faruktayyar", re.IGNORECASE)),
    ("private_key_block", re.compile("-----" + "BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("api_token_sk", re.compile(r"\bsk-" + r"[A-Za-z0-9_-]{24,}")),
    ("api_token_aws", re.compile(r"\bAKIA" + r"[0-9A-Z]{16}\b")),
    ("api_token_gh", re.compile(r"\bghp_" + r"[A-Za-z0-9]{20,}\b")),
    ("placeholder_config", re.compile("being " + "configured", re.IGNORECASE)),
    ("placeholder_soon", re.compile("coming " + "soon", re.IGNORECASE)),
    ("placeholder_todo", re.compile(r"\bTO" + r"DO\s*:", re.IGNORECASE)),
    ("hardcoded_user_path", re.compile(r"C:[\\/]+Users[\\/]+" + "behlu", re.IGNORECASE)),
)


def _list_files(root: Path) -> list[Path]:
    result = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=False)
    paths: list[Path] = []
    if result.returncode == 0 and result.stdout.strip():
        for line in result.stdout.splitlines():
            p = root / line
            if p.is_file():
                paths.append(p)
    else:
        for p in root.rglob("*"):
            if p.is_file() and ".git" not in p.parts and "__pycache__" not in p.parts:
                paths.append(p)
    dist_site = root / "dist" / "site"
    if dist_site.is_dir():
        for p in dist_site.rglob("*"):
            if p.is_file() and p not in paths:
                paths.append(p)
    return sorted(paths)


def _read_embedded_keys(license_file: Path) -> dict[str, Any] | None:
    if not license_file.is_file():
        return None
    tree = ast.parse(license_file.read_text(encoding="utf-8"), filename=str(license_file))
    for node in tree.body:
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "EMBEDDED_PUBLIC_KEYS":
            value = ast.literal_eval(node.value) if node.value is not None else None
            return value if isinstance(value, dict) else None
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if getattr(target, "id", "") == "EMBEDDED_PUBLIC_KEYS":
                    value = ast.literal_eval(node.value)
                    return value if isinstance(value, dict) else None
    return None


def _latest_git_tag(root: Path) -> str | None:
    result = subprocess.run(
        ["git", "describe", "--tags", "--abbrev=0"],
        cwd=root,
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    tag = result.stdout.strip()
    return tag.lstrip("v") if tag else None


def run_preflight(root: Path = ROOT, *, strict_keys: bool = False) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, Any] = {}

    license_path = root / "LICENSE"
    if not license_path.is_file():
        errors.append("LICENSE file is missing")
        checks["license"] = "FAIL"
    else:
        lic_text = license_path.read_text(encoding="utf-8")
        if "Copyright (c) 2026 BFTYYR" not in lic_text:
            errors.append("LICENSE is missing 'Copyright (c) 2026 BFTYYR'")
            checks["license"] = "FAIL"
        else:
            checks["license"] = "PASS"

    pyproject_path = root / "pyproject.toml"
    pyproject_version = ""
    if not pyproject_path.is_file():
        errors.append("pyproject.toml is missing")
        checks["dependencies"] = "FAIL"
    else:
        data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
        project = data.get("project", {})
        pyproject_version = str(project.get("version", ""))
        deps = project.get("dependencies", None)
        if deps == []:
            checks["dependencies"] = "PASS"
        else:
            errors.append(f"project.dependencies must be empty, found: {deps!r}")
            checks["dependencies"] = "FAIL"

    init_path = root / "veritas_gate" / "__init__.py"
    pkg_version = ""
    if init_path.is_file():
        match = re.search(r'__version__\s*=\s*"([^"]+)"', init_path.read_text(encoding="utf-8"))
        pkg_version = match.group(1) if match else ""

    tag_version = _latest_git_tag(root)
    version_sources = {"pyproject": pyproject_version, "package": pkg_version}
    if tag_version:
        version_sources["git_tag"] = tag_version
    distinct_versions = {v for v in version_sources.values() if v}
    if not pyproject_version or len(distinct_versions) > 1:
        errors.append(f"version mismatch: {version_sources}")
        checks["version_parity"] = "FAIL"
    else:
        dist_index = root / "dist" / "site" / "index.html"
        if dist_index.is_file() and pyproject_version not in dist_index.read_text(encoding="utf-8"):
            errors.append(f"dist/site/index.html does not contain version {pyproject_version}")
            checks["version_parity"] = "FAIL"
        else:
            checks["version_parity"] = "PASS"

    scan_hits: list[str] = []
    for path in _list_files(root):
        rel = path.relative_to(root).as_posix()
        if path.suffix.lower() not in _TEXT_EXTS and path.name != "LICENSE":
            continue
        if rel.startswith("tests/"):
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        for label, pattern in _SCAN_RULES:
            if pattern.search(text):
                scan_hits.append(f"{label}: {rel}")
    if scan_hits:
        errors.extend(scan_hits)
        checks["hygiene_scan"] = "FAIL"
    else:
        checks["hygiene_scan"] = "PASS"

    keys_file = root / "veritas_gate" / "licensing" / "offline_license.py"
    keys = _read_embedded_keys(keys_file)
    if keys is None:
        errors.append("EMBEDDED_PUBLIC_KEYS could not be parsed from veritas_gate/licensing/offline_license.py")
        checks["embedded_public_keys"] = "FAIL"
    elif not keys:
        msg = (
            "[HUMAN_STEP_REQUIRED] EMBEDDED_PUBLIC_KEYS is empty in "
            "veritas_gate/licensing/offline_license.py; embed offline P-256 public key before tagging/publishing"
        )
        warnings.append(msg)
        if strict_keys:
            errors.append(msg)
            checks["embedded_public_keys"] = "FAIL"
        else:
            checks["embedded_public_keys"] = "HUMAN_STEP_REQUIRED"
    else:
        checks["embedded_public_keys"] = "PASS"

    site_dir = root / "dist" / "site"
    legal_pages = ("privacy.html", "terms.html", "refund.html")
    site_index = site_dir / "index.html"
    missing_legal: list[str] = []
    if not site_index.is_file():
        missing_legal.append("dist/site/index.html")
    else:
        index_html = site_index.read_text(encoding="utf-8")
        for page_name in legal_pages:
            if not (site_dir / page_name).is_file():
                missing_legal.append(f"dist/site/{page_name}")
            if not re.search(rf'href="(?:\./)?{re.escape(page_name)}"', index_html):
                missing_legal.append(f"missing footer/page link to {page_name} in dist/site/index.html")
    if missing_legal:
        errors.extend(missing_legal)
        checks["legal_pages"] = "FAIL"
    else:
        checks["legal_pages"] = "PASS"

    ok = not errors
    return {
        "repo": root.name,
        "version": pyproject_version,
        "ok": ok,
        "checks": checks,
        "warnings": warnings,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only VERITAS-GATE release preflight checker.")
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--json", action="store_true", dest="as_json")
    parser.add_argument("--strict-keys", action="store_true")
    args = parser.parse_args(argv)

    report = run_preflight(args.root.resolve(), strict_keys=args.strict_keys)
    if args.as_json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        sys.stdout.write(f"release_preflight {report['repo']} v{report['version']}: {'PASS' if report['ok'] else 'FAIL'}\n")
        for key, value in report["checks"].items():
            sys.stdout.write(f"  - {key}: {value}\n")
        for warn in report["warnings"]:
            sys.stdout.write(f"  WARN: {warn}\n")
        for err in report["errors"]:
            sys.stdout.write(f"  FAIL: {err}\n")
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
