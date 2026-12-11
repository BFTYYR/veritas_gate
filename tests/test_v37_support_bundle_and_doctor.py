"""v3.7 support bundle and extended doctor: the zip carries counters and health only, never PII, keys, tokens or the organisation name."""
from __future__ import annotations

import hashlib
import io
import json
import secrets
import zipfile
from pathlib import Path

import pytest

from veritas_gate import __version__
from veritas_gate.__main__ import main
from veritas_gate.audit import support_bundle
from veritas_gate.audit.audit_mode import AuditSink
from veritas_gate.licensing import offline_license as lic

TCKN = "10000000146"
IBAN = "TR330006100519786457841326"
API_KEY = "sk-" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"
ORG = "SecretOrgName Holding"
NOW = 1_800_000_000


def seeded_db(tmp_path: Path) -> Path:
    sink = AuditSink(tmp_path / "audit_ledger.db", enterprise_kinds=True)
    sink.observe({"messages": [{"content": f"musteri {TCKN} hesap {IBAN} anahtar {API_KEY}"}]}, "excel-copilot", "api.openai.com")
    sink.flush()
    sink.close()
    return tmp_path / "audit_ledger.db"


@pytest.fixture
def licensed(tmp_path, monkeypatch):
    d = secrets.randbelow(lic.N - 1) + 1
    public = lic.public_from_private(d)
    kid = lic.key_id(public)
    token = lic.sign_payload(d, {"v": 1, "product": "veritas-gate", "tier": "team", "kid": kid, "org": ORG, "seats": 5, "iat": 1, "exp": None})
    token_file = tmp_path / "license.vg1"
    token_file.write_text(token + "\n", encoding="utf-8")
    pub = tmp_path / "pub.pem"
    pub.write_text(lic.public_key_pem(public), encoding="utf-8")
    monkeypatch.setattr(lic, "default_license_path", lambda: token_file)
    monkeypatch.setenv("VERITAS_LICENSE_PUBKEY", str(pub))
    return token


def run_bundle(tmp_path: Path, capsys, config: Path | None = None) -> tuple[Path, dict]:
    out = tmp_path / "support.zip"
    argv = ["--ledger", str(tmp_path / "ledger.db"), "support-bundle", "--out", str(out), "--db", str(seeded_db(tmp_path)), "--port", "8793"]
    assert main([*argv, *(["--config", str(config)] if config else [])]) == 0
    return out, json.loads(capsys.readouterr().out)


def all_bytes(path: Path) -> bytes:
    with zipfile.ZipFile(path) as archive:
        return path.read_bytes() + b"".join(archive.read(name) for name in archive.namelist())


def test_bundle_holds_the_expected_files_with_a_matching_manifest(tmp_path, capsys, licensed):
    out, summary = run_bundle(tmp_path, capsys)
    assert summary["doctor"] == "PASS" and summary["bytes"] == out.stat().st_size
    with zipfile.ZipFile(out) as archive:
        names = sorted(archive.namelist())
        assert names == ["MANIFEST.sha256", "audit_meta.json", "config.json", "doctor.json", "environment.json", "license_status.json", "version.json"]
        assert archive.testzip() is None
        manifest = dict(line.split("  ", 1)[::-1] for line in archive.read("MANIFEST.sha256").decode("ascii").splitlines())
        assert sorted(manifest) == [n for n in names if n != "MANIFEST.sha256"]
        for name, digest in manifest.items():
            assert hashlib.sha256(archive.read(name)).hexdigest() == digest
        assert json.loads(archive.read("version.json")) == {"veritas_gate": __version__}
        meta = json.loads(archive.read("audit_meta.json"))
        assert meta["received_events"] >= 1 and set(meta) == {"received_events", "written_events", "dropped_events"}
        doctor = json.loads(archive.read("doctor.json"))
        assert doctor["verdict"] == "PASS" and doctor["dependencies"] == {"external": [], "count": 0} and doctor["fpe"]["ok"] is True
        assert all(set(check) == {"name", "ok"} for check in doctor["checks"])


def test_zero_raw_pii_key_token_or_organisation_in_any_byte_of_the_zip(tmp_path, capsys, licensed):
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"mode": "audit-only", "profile": "default", "redaction_mode": "mask", "port": 8787, "api_key": API_KEY, "org": ORG,
                                  "note": TCKN}), encoding="utf-8")
    out, _ = run_bundle(tmp_path, capsys, config)
    blob = all_bytes(out)
    for secret in (TCKN, IBAN, API_KEY, ORG, licensed, licensed.split(".")[1], str(tmp_path), "Users"):
        assert secret.encode() not in blob, secret
    with zipfile.ZipFile(out) as archive:
        assert json.loads(archive.read("config.json")) == {"mode": "audit-only", "profile": "default", "redaction_mode": "mask", "port": 8787}
        shown = json.loads(archive.read("license_status.json"))
    assert shown == {"valid": True, "code": "VALID", "tier": "team", "exp": None}


def test_without_a_license_or_config_the_bundle_still_builds(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(lic, "default_license_path", lambda: tmp_path / "absent.vg1")
    out, summary = run_bundle(tmp_path, capsys)
    with zipfile.ZipFile(out) as archive:
        assert json.loads(archive.read("license_status.json"))["code"] == "NO_LICENSE" and json.loads(archive.read("config.json")) == {}
    assert summary["files"][0] == "MANIFEST.sha256"


def test_the_bundle_is_reproducible_for_identical_inputs(tmp_path):
    files = support_bundle.build_files({"verdict": "PASS"}, {"valid": False, "code": "NO_LICENSE", "tier": None, "exp": None}, None, None)
    first, second = tmp_path / "a.zip", tmp_path / "b.zip"
    support_bundle.write_bundle(first, files)
    support_bundle.write_bundle(second, files)
    assert first.read_bytes() == second.read_bytes() and not list(tmp_path.glob("*.tmp"))


@pytest.mark.parametrize("stored", [{"mode": "x" * 99}, {"port": True}, {"port": 70000}, {"profile": "a b"}, {"mode": 5}, [], "text"])
def test_config_redaction_drops_anything_that_is_not_a_short_word_or_a_port(tmp_path, stored):
    path = tmp_path / "c.json"
    path.write_text(json.dumps(stored), encoding="utf-8")
    assert support_bundle.redacted_config(path) == {}
    assert support_bundle.redacted_config(tmp_path / "missing.json") == {} and support_bundle.redacted_config(None) == {}
    path.write_text("{not json", encoding="utf-8")
    assert support_bundle.redacted_config(path) == {}


def test_doctor_json_reports_version_dependencies_wal_fpe_and_license(tmp_path, capsys, licensed):
    assert main(["--ledger", str(tmp_path / "l.db"), "doctor", "--json", "--port", "8794"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["verdict"] == "PASS" and report["version"] == __version__
    assert report["dependencies"] == {"external": [], "count": 0}
    assert report["sqlite"]["wal"] is True and report["fpe"]["ok"] is True
    assert report["license"]["valid"] is True and report["license"]["tier"] == "team" and ORG not in json.dumps(report)
    names = {check["name"]: check["ok"] for check in report["checks"]}
    assert names["external dependencies"] and names["fpe self-check"] and names["license"] and names["sqlite WAL"]


def test_doctor_without_a_license_is_still_healthy(tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(lic, "default_license_path", lambda: tmp_path / "absent.vg1")
    assert main(["--ledger", str(tmp_path / "l.db"), "doctor", "--json", "--port", "8795"]) == 0
    assert json.loads(capsys.readouterr().out)["license"]["code"] == "NO_LICENSE"
    assert main(["--ledger", str(tmp_path / "l.db"), "doctor", "--port", "8795"]) == 0
    assert "external dependencies" in capsys.readouterr().out


def test_external_dependency_scan_flags_a_third_party_import(tmp_path):
    (tmp_path / "ok.py").write_text("import json\nfrom pathlib import Path\nfrom veritas_gate import x\nfrom . import y\n", encoding="utf-8")
    assert support_bundle.external_dependencies(tmp_path) == []
    (tmp_path / "bad.py").write_text("import requests.adapters\nfrom numpy import array\n", encoding="utf-8")
    assert support_bundle.external_dependencies(tmp_path) == ["numpy", "requests"]


def test_bundle_zip_in_memory_is_a_valid_zip(tmp_path, capsys, licensed):
    out, _ = run_bundle(tmp_path, capsys)
    assert zipfile.is_zipfile(io.BytesIO(out.read_bytes()))
