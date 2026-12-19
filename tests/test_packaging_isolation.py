"""Phase 1: offline wheel build, isolated site-packages, zipimport, and clean-CWD CLI verification."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from veritas_gate import __version__

REPO = Path(__file__).resolve().parents[1]
ASSETS = ("/", "/index.html", "/styles.css", "/app.js", "/favicon.svg")


def _clean_env(extra_path: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    env["PYTHONPATH"] = str(extra_path)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def _build_offline_wheel(outdir: Path) -> Path:
    pytest.importorskip("build")
    proc = subprocess.run(
        [sys.executable, "-B", "-m", "build", "--wheel", "--no-isolation", "--skip-dependency-check", "--outdir", str(outdir), str(REPO)],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert proc.returncode == 0, f"wheel build failed:\n{proc.stdout}\n{proc.stderr}"
    wheels = list(outdir.glob("veritas_gate-*.whl"))
    assert len(wheels) == 1
    return wheels[0]


def test_offline_wheel_runs_from_isolated_site_and_zipimport(tmp_path: Path) -> None:
    wheel_dir = tmp_path / "wheelhouse"
    wheel_dir.mkdir()
    wheel = _build_offline_wheel(wheel_dir)

    isolated_site = tmp_path / "isolated_site"
    isolated_site.mkdir()
    with zipfile.ZipFile(wheel, "r") as zf:
        names = set(zf.namelist())
        for rel in ("veritas_gate/web/index.html", "veritas_gate/web/styles.css", "veritas_gate/web/app.js", "veritas_gate/web/favicon.svg"):
            assert rel in names, f"missing package-data {rel} in wheel"
        zf.extractall(isolated_site)

    clean_cwd = tmp_path / "clean_cwd"
    clean_cwd.mkdir()
    env = _clean_env(isolated_site)

    # 1) Verify imported location and all cockpit assets load via importlib.resources from isolated site-packages.
    probe_code = (
        "import json, pathlib, veritas_gate; "
        "from veritas_gate.web import cockpit; "
        f"assets = {{p: (cockpit.asset(p)[0], len(cockpit.asset(p)[1])) for p in {ASSETS!r}}}; "
        "print(json.dumps({'file': str(pathlib.Path(veritas_gate.__file__).resolve()), 'assets': assets}))"
    )
    probe = subprocess.run([sys.executable, "-B", "-c", probe_code], cwd=clean_cwd, env=env, capture_output=True, text=True, timeout=60, check=False)
    assert probe.returncode == 0, f"{probe.stdout}\n{probe.stderr}"
    info = json.loads(probe.stdout)
    assert Path(info["file"]).is_relative_to(isolated_site.resolve()), info["file"]
    assert all(size > 0 for _ct, size in info["assets"].values()), info["assets"]

    # 2) Verify CLI entrypoints from clean CWD outside the git repo.
    ver = subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "--version"], cwd=clean_cwd, env=env, capture_output=True, text=True, timeout=60, check=False)
    assert ver.returncode == 0 and ver.stdout.strip() == __version__

    ledger = clean_cwd / "ledger.db"
    doc = subprocess.run(
        [sys.executable, "-B", "-m", "veritas_gate", "--ledger", str(ledger), "doctor", "--json"],
        cwd=clean_cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert doc.returncode == 0, f"{doc.stdout}\n{doc.stderr}"
    report = json.loads(doc.stdout)
    assert report["verdict"] == "PASS"
    assert report["hooks"]["checkout"] is False
    assert report["dependencies"]["count"] == 0

    iban = "TR33 0006 1005 1978 6457 8413 26"
    san = subprocess.run(
        [sys.executable, "-B", "-m", "veritas_gate", "--ledger", str(ledger), "sanitize", "--text", f"IBAN {iban}"],
        cwd=clean_cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert san.returncode == 0, f"{san.stdout}\n{san.stderr}"
    assert iban not in san.stdout and "IBAN" in san.stdout

    # 3) Verify zipimport directly from the .whl archive works for cockpit resources.
    zip_env = _clean_env(wheel)
    zip_probe = subprocess.run([sys.executable, "-B", "-c", probe_code], cwd=clean_cwd, env=zip_env, capture_output=True, text=True, timeout=60, check=False)
    assert zip_probe.returncode == 0, f"zipimport failed:\n{zip_probe.stdout}\n{zip_probe.stderr}"
    zip_info = json.loads(zip_probe.stdout)
    assert wheel.name in zip_info["file"], zip_info["file"]
    assert all(size > 0 for _ct, size in zip_info["assets"].values()), zip_info["assets"]
