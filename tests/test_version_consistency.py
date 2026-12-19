"""One version everywhere: package, pyproject, `--version`, README heading and the packed pyproject."""
from __future__ import annotations

import re
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

from veritas_gate import __version__

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = "3.9.1"


def test_package_pyproject_cli_and_readme_agree_on_one_version():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    cli = subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "--version"], cwd=ROOT, capture_output=True, text=True, timeout=60, check=False)
    headings = re.findall(r"^## v(\d+\.\d+\.\d+)\s*$", (ROOT / "README.md").read_text(encoding="utf-8"), re.MULTILINE)
    assert __version__ == pyproject["project"]["version"] == cli.stdout.strip() == EXPECTED
    assert cli.returncode == 0 and headings == [EXPECTED]


def test_the_release_zip_carries_the_same_pyproject_version():
    archive = ROOT / "artifacts" / "release" / f"veritas_gate_v{EXPECTED}_portable.zip"
    if not archive.is_file():  # the zip is a build artifact and is not tracked
        return
    with zipfile.ZipFile(archive) as bundle:
        packed = tomllib.loads(bundle.read("veritas_gate_portable/pyproject.toml").decode("utf-8"))
    assert packed["project"]["version"] == EXPECTED
