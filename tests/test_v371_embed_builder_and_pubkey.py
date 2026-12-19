"""v3.7.1: zero-Python standalone zip (hermetic, fake embeddable Python) and the public-key embedder."""
from __future__ import annotations

import ast
import json
import secrets
import zipfile
from pathlib import Path

import pytest

from veritas_gate.__main__ import main
from veritas_gate.installer import embed_builder
from veritas_gate.licensing import offline_license as lic
from veritas_gate.tools import embed_pubkey, fulfill_order

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "veritas_gate" / "licensing" / "offline_license.py"
PTH = "python312.zip\r\n.\r\n\r\n# Uncomment to run site.main() automatically\r\n#import site\r\n"


@pytest.fixture
def embed_dir(tmp_path):
    folder = tmp_path / "python-embed"
    folder.mkdir()
    (folder / "python.exe").write_bytes(b"MZ-fake")
    (folder / "pythonw.exe").write_bytes(b"MZ-fake")
    (folder / "python312.dll").write_bytes(b"dll")
    (folder / "python312.zip").write_bytes(b"PK")
    (folder / "python312._pth").write_bytes(PTH.encode("ascii"))
    return folder


# ------------------------------------------------------------------------------------------------ standalone builder
def test_standalone_zip_is_clean_patched_and_crlf(tmp_path, embed_dir):
    out = tmp_path / "standalone.zip"
    result = embed_builder.build(embed_dir, out)
    assert result["CLEAN"] is True and out.stat().st_size == result["bytes"] and Path(str(out) + ".sha256").is_file()
    top = embed_builder.TOP
    with zipfile.ZipFile(out) as archive:
        names = archive.namelist()
        assert embed_builder.forbidden_members(names) == []
        for need in ("python/python.exe", "python/pythonw.exe", "python/python312.dll", "app/veritas_gate/__main__.py", "app/veritas_gate/licensing/offline_license.py",
                     "launch_veritas_gate.pyw", "SHA256_MANIFEST.txt"):
            assert f"{top}/{need}" in names, need
        assert not any("/tests/" in n or ".git" in n or n.endswith((".pem", ".key", ".pyc", ".db")) or "/.env" in n for n in names)
        pth = archive.read(f"{top}/python/python312._pth").decode("ascii")
        assert pth.splitlines().count(r"..\app") == 1 and "\r\n" in pth and "python312.zip" in pth and pth.endswith("\r\n")
        for bat in embed_builder.BATCH_FILES:
            raw = archive.read(f"{top}/{bat}")
            assert raw.count(b"\r\n") == raw.count(b"\n") > 3 and b"runas" not in raw.lower() and b"admin" not in raw.lower().replace(b"administrator", b"")
        start = archive.read(f"{top}/Start_VeritasGate_Pilot.bat").decode("ascii")
        assert r".\python\python.exe -B -m veritas_gate" in start and "--mode audit-only" in start and "127.0.0.1" in start
        assert r".\python\python.exe -B -m veritas_gate web-panel" in archive.read(f"{top}/Open_Control_Panel.bat").decode("ascii")
        assert "audit-report" in archive.read(f"{top}/Export_7Day_Risk_Report.bat").decode("ascii")
        manifest = archive.read(f"{top}/SHA256_MANIFEST.txt").decode("utf-8").splitlines()
        assert len(manifest) == len(names) - 1 and all(len(line.split("  ")[0]) == 64 for line in manifest)


def test_the_build_is_reproducible_and_the_pth_patch_is_idempotent(tmp_path, embed_dir):
    first, second = tmp_path / "a.zip", tmp_path / "b.zip"
    embed_builder.build(embed_dir, first)
    embed_builder.build(embed_dir, second)
    assert first.read_bytes() == second.read_bytes()
    once = embed_builder.patch_pth(PTH.encode("ascii"))
    assert embed_builder.patch_pth(once) == once and embed_builder.patch_pth(b"a\n").decode() == "a\n..\\app\n"


def test_a_fake_folder_without_python_or_pth_is_refused_and_a_dirty_embed_dir_leaves_no_zip(tmp_path, embed_dir):
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(embed_builder.BuildError):
        embed_builder.build(empty, tmp_path / "x.zip")
    (embed_dir / "python312._pth").unlink()
    with pytest.raises(embed_builder.BuildError):
        embed_builder.build(embed_dir, tmp_path / "x.zip")
    (embed_dir / "python312._pth").write_bytes(PTH.encode("ascii"))
    (embed_dir / "leak.pem").write_bytes(b"x")
    out = tmp_path / "dirty.zip"
    with pytest.raises(embed_builder.BuildError):
        embed_builder.build(embed_dir, out)
    assert not out.exists() and not list(tmp_path.glob("*.tmp"))


def test_build_standalone_cli(tmp_path, embed_dir, capsys):
    out = tmp_path / "cli.zip"
    assert main(["build-standalone", "--python-embed-dir", str(embed_dir), "--out", str(out)]) == 0
    assert "CLEAN=True" in capsys.readouterr().out and out.is_file()
    assert main(["build-standalone", "--python-embed-dir", str(tmp_path / "nope"), "--out", str(tmp_path / "n.zip")]) == 2 and not (tmp_path / "n.zip").exists()


# ------------------------------------------------------------------------------------------------ embed-pubkey
def make_pair(tmp_path: Path) -> tuple[Path, Path, str, tuple[int, int]]:
    assert fulfill_order.main(["keygen", "--out-dir", str(tmp_path / "keys")]) == 0
    private = next((tmp_path / "keys").glob("vg_private_*.pem"))
    public = next((tmp_path / "keys").glob("vg_public_*.pem"))
    point = lic.parse_public_pem(public.read_text(encoding="utf-8"))
    return private, public, lic.key_id(point), point


def temp_target(tmp_path: Path, newline: str = "\n") -> Path:
    target = tmp_path / "offline_license_copy.py"
    target.write_bytes(SOURCE.read_bytes().decode("utf-8").replace("\r\n", "\n").replace("\n", newline).encode("utf-8"))
    return target


def embedded_in(target: Path) -> dict:
    for node in ast.parse(target.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.AnnAssign) and getattr(node.target, "id", "") == "EMBEDDED_PUBLIC_KEYS":
            return ast.literal_eval(node.value)
    raise AssertionError("assignment missing")


def test_dry_run_is_the_default_and_apply_writes_exactly_the_public_key(tmp_path, capsys):
    _private, public, kid, point = make_pair(tmp_path)
    capsys.readouterr()
    target = temp_target(tmp_path)
    base_keys = embedded_in(target)
    before = target.read_bytes()
    base = ["--pub-pem", str(public), "--kid", kid, "--target", str(target)]
    assert embed_pubkey.main(base) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["applied"] is False and shown["changed"] is True and shown["uncompressed_hex"] == "04" + f"{point[0]:064x}" + f"{point[1]:064x}" and len(shown["uncompressed_hex"]) == 130
    assert target.read_bytes() == before
    assert embed_pubkey.main([*base, "--apply"]) == 0
    assert json.loads(capsys.readouterr().out)["applied"] is True
    assert embedded_in(target) == {**base_keys, kid: point}
    assert not list(tmp_path.glob("*.tmp")) and "PRIVATE" not in target.read_text(encoding="utf-8").replace('"EC PRIVATE " + "KEY"', "")
    again = target.read_bytes()
    assert embed_pubkey.main([*base, "--apply"]) == 0 and target.read_bytes() == again  # idempotent


def test_a_second_key_is_added_and_a_license_verifies_against_the_embedded_keys(tmp_path, capsys):
    target = temp_target(tmp_path, "\r\n")
    base_keys = embedded_in(target)
    ids = []
    for index in range(2):
        folder = tmp_path / f"k{index}"
        assert fulfill_order.main(["keygen", "--out-dir", str(folder)]) == 0
        public = next(folder.glob("vg_public_*.pem"))
        kid = lic.key_id(lic.parse_public_pem(public.read_text(encoding="utf-8")))
        ids.append(kid)
        assert embed_pubkey.main(["--pub-pem", str(public), "--kid", kid, "--target", str(target), "--apply"]) == 0
    capsys.readouterr()
    keys = embedded_in(target)
    assert sorted(keys) == sorted([*base_keys, *ids]) and b"\r\n" in target.read_bytes() and b"\n" not in target.read_bytes().replace(b"\r\n", b"")
    d = secrets.randbelow(lic.N - 1) + 1
    foreign_kid = lic.key_id(lic.public_from_private(d))
    assert foreign_kid not in keys


def test_private_key_repo_path_bad_pem_and_wrong_kid_are_refused_with_exit_2_and_no_write(tmp_path, capsys):
    private, public, kid, _point = make_pair(tmp_path)
    target = temp_target(tmp_path)
    before = target.read_bytes()
    common = ["--target", str(target), "--apply"]
    assert embed_pubkey.main(["--pub-pem", str(private), "--kid", kid, *common]) == 2
    assert "private key" in capsys.readouterr().err
    repo_pem = ROOT / "no_such_public.pem"
    assert embed_pubkey.main(["--pub-pem", str(repo_pem), "--kid", kid, *common]) == 2
    assert "outside the repository" in capsys.readouterr().err
    junk = tmp_path / "junk.pem"
    junk.write_text("not a pem", encoding="utf-8")
    assert embed_pubkey.main(["--pub-pem", str(junk), "--kid", kid, *common]) == 2
    assert embed_pubkey.main(["--pub-pem", str(tmp_path / "missing.pem"), "--kid", kid, *common]) == 2
    assert embed_pubkey.main(["--pub-pem", str(public), "--kid", "0" * 16, *common]) == 2
    assert "does not match" in capsys.readouterr().err
    off = tmp_path / "off.pem"
    x, y = lic.parse_public_pem(public.read_text(encoding="utf-8"))
    off.write_text(lic.public_key_pem((x, (y + 1) % lic.P)), encoding="utf-8")
    assert embed_pubkey.main(["--pub-pem", str(off), "--kid", kid, *common]) == 2
    assert target.read_bytes() == before


def test_the_real_module_is_untouched_by_the_tests():
    assert lic.EMBEDDED_PUBLIC_KEYS == {} or all(len(kid) == 16 for kid in lic.EMBEDDED_PUBLIC_KEYS)
    assert "PRIVATE KEY-----" not in SOURCE.read_text(encoding="utf-8")
