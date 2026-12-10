"""Zero-admin Windows installer: dry run writes nothing, --apply installs, uninstall keeps the customer's audit data unless --purge-data.

Hermetic: every path is under tmp_path and the HKCU Run key is an in-memory double, so the host registry and %LOCALAPPDATA% are never touched.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest

from veritas_gate.__main__ import main
from veritas_gate.installer import windows_installer as wi

LEDGER_BYTES = b"SQLite format 3\x00 fake customer audit ledger"


def _tree(root: Path) -> list[str]:
    return sorted(p.relative_to(root).as_posix() for p in root.rglob("*")) if root.exists() else []


def _options(tmp_path: Path, **kw) -> wi.InstallOptions:
    base = {"mode": "audit-only", "profile": "default", "redaction_mode": "mask", "port": 8787, "autostart": False}
    base.update(kw)
    return wi.build_options(tmp_path / "VG", base["mode"], base["profile"], base["redaction_mode"], base["port"], base["autostart"])


def _cli(argv: list[str], registry: wi.InMemoryRegistry, capsys) -> tuple[int, str, str]:
    with mock.patch("veritas_gate.__main__._run_key_backend", return_value=registry):
        code = main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_dry_run_is_the_default_and_writes_nothing_to_disk_or_registry(tmp_path, capsys):
    registry = wi.InMemoryRegistry()
    code, out, err = _cli(["install", "--install-dir", str(tmp_path / "VG"), "--autostart", "--json"], registry, capsys)
    plan = json.loads(out)
    assert code == 0 and err == "" and plan["dry_run"] is True and plan["admin_required"] is False and plan["network"] is False
    assert plan["settings"]["host"] == "127.0.0.1" and plan["autostart"]["enabled"] is True
    assert not (tmp_path / "VG").exists() and registry.writes == 0 and registry.values == {}


def test_dry_run_flag_is_the_same_as_the_default(tmp_path, capsys):
    code, out, _err = _cli(["install", "--dry-run", "--install-dir", str(tmp_path / "VG")], wi.InMemoryRegistry(), capsys)
    assert code == 0 and out.startswith("DRY RUN") and not (tmp_path / "VG").exists()


def test_apply_installs_program_config_and_data_folder_without_secrets(tmp_path, capsys):
    registry = wi.InMemoryRegistry()
    code, _out, err = _cli(["install", "--apply", "--install-dir", str(tmp_path / "VG"), "--profile", "finance-kvkk", "--redaction-mode", "fpe", "--port", "9123"], registry, capsys)
    assert code == 0 and err == ""
    root = tmp_path / "VG"
    config = json.loads((root / "config.json").read_text(encoding="utf-8"))
    assert config["mode"] == "audit-only" and config["profile"] == "finance-kvkk" and config["redaction_mode"] == "fpe" and config["port"] == 9123 and config["host"] == "127.0.0.1"
    assert not {"token", "api_key", "password", "secret"} & set(config)
    assert (root / "app" / "veritas_gate" / "__main__.py").is_file() and (root / "app" / "launch_veritas_gate.pyw").is_file() and (root / "data").is_dir()
    assert not list(root.rglob("*.tmp")) and not list(root.rglob("__pycache__"))
    assert registry.writes == 0  # autostart was not requested


def test_autostart_writes_only_the_one_run_value(tmp_path):
    registry = wi.InMemoryRegistry({"SomethingElse": "keep"})
    wi.apply_install(_options(tmp_path, autostart=True), registry)
    assert set(registry.values) == {"SomethingElse", wi.RUN_VALUE_NAME}
    assert str(tmp_path / "VG") in registry.values[wi.RUN_VALUE_NAME] and "launch_veritas_gate.pyw" in registry.values[wi.RUN_VALUE_NAME]


@pytest.mark.parametrize("kwargs", [{"profile": "no-such-profile"}, {"mode": "block-everything"}, {"redaction_mode": "rot13"}, {"port": 80}, {"port": 70000}, {"port": "8787"}, {"port": True}])
def test_invalid_choices_are_rejected_cleanly(tmp_path, kwargs):
    with pytest.raises(wi.InstallerError):
        _options(tmp_path, **kwargs)
    assert not (tmp_path / "VG").exists()


def test_cli_rejects_bad_input_without_a_traceback_and_writes_nothing(tmp_path, capsys):
    registry = wi.InMemoryRegistry()
    for extra in (["--profile", "nope"], ["--port", "80"], ["--mode", "x"], ["--redaction-mode", "y"]):
        code, out, err = _cli(["install", "--apply", "--install-dir", str(tmp_path / "VG"), *extra], registry, capsys)
        assert code == 1 and out == "" and err.startswith("install refused:") and "Traceback" not in err
    assert not (tmp_path / "VG").exists() and registry.writes == 0


def test_path_traversal_relative_and_root_install_dirs_are_rejected(tmp_path, capsys):
    registry = wi.InMemoryRegistry()
    for bad in (str(tmp_path / "a" / ".." / "b"), "relative\\folder", str(Path(tmp_path.anchor)), str(Path.home())):
        code, _out, err = _cli(["install", "--apply", "--install-dir", bad], registry, capsys)
        assert code == 1 and err.startswith("install refused:") and "Traceback" not in err
    assert not (tmp_path / "b").exists() and registry.writes == 0


def test_a_foreign_non_empty_folder_is_never_adopted(tmp_path):
    foreign = tmp_path / "VG"
    foreign.mkdir()
    (foreign / "my_notes.txt").write_text("not ours", encoding="utf-8")
    with pytest.raises(wi.InstallerError):
        wi.apply_install(_options(tmp_path))
    assert _tree(foreign) == ["my_notes.txt"]


def test_uninstall_removes_program_and_run_key_but_preserves_the_audit_ledger(tmp_path, capsys):
    registry = wi.InMemoryRegistry({"SomethingElse": "keep"})
    options = _options(tmp_path, autostart=True)
    wi.apply_install(options, registry)
    (options.data_dir / "audit_ledger.db").write_bytes(LEDGER_BYTES)
    (options.data_dir / "veritas_shadow_risk_report.html").write_text("<html>report</html>", encoding="utf-8")
    code, out, _err = _cli(["uninstall", "--apply", "--install-dir", str(options.install_dir), "--json"], registry, capsys)
    assert code == 0 and json.loads(out)["data_preserved"] == ["audit_ledger.db", "veritas_shadow_risk_report.html"]
    assert (options.data_dir / "audit_ledger.db").read_bytes() == LEDGER_BYTES
    assert _tree(options.install_dir) == ["data", "data/audit_ledger.db", "data/veritas_shadow_risk_report.html"]
    assert registry.values == {"SomethingElse": "keep"}


def test_purge_data_is_the_only_way_to_delete_the_ledger(tmp_path):
    registry = wi.InMemoryRegistry()
    options = _options(tmp_path)
    wi.apply_install(options, registry)
    (options.data_dir / "audit_ledger.db").write_bytes(LEDGER_BYTES)
    wi.apply_uninstall(options.install_dir, registry, purge_data=True)
    assert not options.install_dir.exists()


def test_uninstall_dry_run_changes_nothing(tmp_path, capsys):
    registry = wi.InMemoryRegistry()
    options = _options(tmp_path, autostart=True)
    wi.apply_install(options, registry)
    (options.data_dir / "audit_ledger.db").write_bytes(LEDGER_BYTES)
    before, writes = _tree(options.install_dir), registry.writes
    code, out, _err = _cli(["uninstall", "--install-dir", str(options.install_dir), "--purge-data"], registry, capsys)
    assert code == 0 and out.startswith("DRY RUN") and "DATA DELETED" in out
    assert _tree(options.install_dir) == before and registry.writes == writes and wi.RUN_VALUE_NAME in registry.values


def test_uninstall_refuses_a_folder_that_is_not_an_install(tmp_path, capsys):
    stranger = tmp_path / "other"
    stranger.mkdir()
    (stranger / "keep.txt").write_text("x", encoding="utf-8")
    code, _out, err = _cli(["uninstall", "--apply", "--install-dir", str(stranger)], wi.InMemoryRegistry(), capsys)
    assert code == 1 and err.startswith("uninstall refused:") and (stranger / "keep.txt").is_file()


def test_a_tampered_manifest_cannot_delete_outside_the_app_folder(tmp_path):
    options = _options(tmp_path)
    wi.apply_install(options)
    victim = tmp_path / "victim.txt"
    victim.write_text("precious", encoding="utf-8")
    manifest = json.loads(options.manifest_path.read_text(encoding="utf-8"))
    manifest["files"].append("../../victim.txt")
    options.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(wi.InstallerError):
        wi.apply_uninstall(options.install_dir)
    assert victim.read_text(encoding="utf-8") == "precious"


def test_reinstall_upgrades_in_place_and_keeps_data(tmp_path):
    options = _options(tmp_path)
    wi.apply_install(options)
    (options.data_dir / "audit_ledger.db").write_bytes(LEDGER_BYTES)
    again = wi.apply_install(_options(tmp_path, mode="enforce", profile="strict-all"))
    assert again["upgrade"] is True and (options.data_dir / "audit_ledger.db").read_bytes() == LEDGER_BYTES
    assert json.loads(options.config_path.read_text(encoding="utf-8"))["mode"] == "enforce"


def test_installer_source_has_no_shell_true_or_network_imports():
    import ast

    tree = ast.parse(Path(wi.__file__).read_text(encoding="utf-8"))
    imported = {n.names[0].name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import)} | {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert not imported & {"socket", "urllib", "http", "requests", "subprocess", "ftplib", "smtplib"}
    assert "shell=True" not in Path(wi.__file__).read_text(encoding="utf-8")
