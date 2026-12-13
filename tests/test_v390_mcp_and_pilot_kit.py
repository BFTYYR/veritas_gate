"""v3.9.0: the read-only MCP stdio server (both protocol generations, a real subprocess) and the sealed 7-day pilot pack (hostile input, traversal, seal,
and a live Chromium Vitrin v3.4 audit of the A4 overview page)."""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tarfile
from html.parser import HTMLParser
from pathlib import Path

import pytest

from tests.conftest import SECRETS
from tests.test_v381_tls_and_signed_aegis import keypair, sign_lock, write_lock
from tests.test_v390_audit_chain import event
from veritas_gate import mcp_server, pilot_kit
from veritas_gate.__main__ import main
from veritas_gate.collector.store import FleetStore

ROOT = Path(__file__).resolve().parent.parent
VITRIN_REV = "127ea78c"
HOSTILE = "<script>alert(1)</script>"
TEXT = f"IBAN {SECRETS['iban']} mail {SECRETS['email']} key {SECRETS['apikey']} on 07.12.2026."


def rpc(method: str, params: dict | None = None, request_id: int | None = 1) -> str:
    message: dict = {"jsonrpc": "2.0", "method": method}
    if request_id is not None:
        message["id"] = request_id
    if params is not None:
        message["params"] = params
    return json.dumps(message)


def run_server(lines: list[str], *args: str, cwd: Path = ROOT) -> tuple[list[dict], str, int]:
    """A real `mcp-serve` subprocess: all lines on stdin, then EOF. Every stdout line must be one JSON object."""
    done = subprocess.run([sys.executable, "-B", "-m", "veritas_gate", "mcp-serve", *args], input=("\n".join(lines) + "\n").encode("utf-8"), cwd=cwd,
                          capture_output=True, timeout=120, check=False, env={**os.environ, "PYTHONPATH": str(ROOT)})
    out = done.stdout.decode("utf-8")
    replies = [json.loads(line) for line in out.splitlines()]  # a stray print would raise here
    return replies, done.stderr.decode("utf-8"), done.returncode


def call(name: str, arguments: dict, request_id: int = 2) -> str:
    return rpc("tools/call", {"name": name, "arguments": arguments}, request_id)


class _TagCollector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.seen: list[tuple[str, tuple[str, ...]]] = []

    def handle_starttag(self, tag, attrs):
        self.seen.append((tag, tuple(sorted(name for name, _ in attrs))))


def _tags(page: str) -> list[tuple[str, tuple[str, ...]]]:
    collector = _TagCollector()
    collector.feed(page)
    return collector.seen


def payload(reply: dict) -> dict:
    return reply["result"]["structuredContent"]


@pytest.fixture
def fleet(tmp_path):
    path = tmp_path / "fleet.db"
    FleetStore(path).ingest([event(i) for i in range(4)])
    return path


# ------------------------------------------------------------------------------------------------ MCP 2026-07-28 (stateless)
def test_stateless_2026_07_28_discover_list_and_calls_without_any_handshake(fleet, tmp_path):
    lock = write_lock(tmp_path / "aegis.lock.json")
    d, pub = keypair(tmp_path, "vendor")
    sign_lock(lock, d, tmp_path / "aegis.lock.sig")
    replies, stderr, code = run_server([
        rpc("server/discover", {}, 1), rpc("tools/list", {}, 2), call("veritas_scan_text", {"text": TEXT}, 3),
        call("veritas_verify_aegis_sig", {"lock": "aegis.lock.json", "sig": "aegis.lock.sig", "pubkey": pub.name}, 4), call("veritas_chain_status", {}, 5),
    ], "--db", str(fleet), "--root", str(tmp_path))
    assert code == 0 and [r["id"] for r in replies] == [1, 2, 3, 4, 5]
    discover, listing, scan, aegis, chain_status = (r["result"] for r in replies)
    assert discover["resultType"] == "complete" and discover["supportedVersions"] == ["2026-07-28", "2025-11-25"] and discover["serverInfo"]["name"] == "veritas-gate"
    assert listing["resultType"] == "complete" and [t["name"] for t in listing["tools"]] == ["veritas_scan_text", "veritas_verify_aegis_sig", "veritas_chain_status"]
    assert all(t["annotations"]["readOnlyHint"] is True and t["inputSchema"]["type"] == "object" for t in listing["tools"])
    assert scan["resultType"] == "complete" and scan["isError"] is False
    found = scan["structuredContent"]
    assert {"IBAN", "EMAIL", "APIKEY"} <= set(found["categories"]) and found["total"] == sum(found["categories"].values()) and "«VG:IBAN:01»" in found["preview"]
    assert aegis["structuredContent"]["status"] == "VERIFIED_SIGNED" and aegis["structuredContent"]["signature_checked"] is True
    assert chain_status["structuredContent"]["status"] == "CHAIN_VALID" and chain_status["structuredContent"]["count"] == 4
    # no raw value anywhere: not in a reply, not in the log
    everything = json.dumps(replies, ensure_ascii=False) + stderr
    for value in (SECRETS["iban"], SECRETS["email"], SECRETS["apikey"]):
        assert value not in everything
    assert "ready on stdio" in stderr and "tools/call veritas_scan_text ok" in stderr


# ------------------------------------------------------------------------------------------------ MCP 2025-11-25 (legacy handshake)
def test_legacy_2025_11_25_initialize_notification_and_tools(fleet, tmp_path):
    replies, _, code = run_server([
        rpc("initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}, 1),
        rpc("notifications/initialized", None, None), rpc("ping", None, 2), rpc("tools/list", None, 3),
        call("veritas_chain_status", {}, 4),
    ], "--db", str(fleet), "--root", str(tmp_path))
    assert code == 0 and [r["id"] for r in replies] == [1, 2, 3, 4]  # the notification got no reply
    assert replies[0]["result"]["protocolVersion"] == "2025-11-25" and replies[0]["result"]["capabilities"] == {"tools": {"listChanged": False}}
    assert replies[1]["result"] == {} and len(replies[2]["result"]["tools"]) == 3
    assert payload(replies[3])["status"] == "CHAIN_VALID"
    unknown, _, _ = run_server([rpc("initialize", {"protocolVersion": "1999-01-01"}, 1)])
    assert unknown[0]["result"]["protocolVersion"] == "2025-11-25"  # an unsupported ask is answered with the version the server speaks


def test_chain_status_reports_tampering_with_the_exact_seq(fleet, tmp_path):
    import sqlite3
    from contextlib import closing
    with closing(sqlite3.connect(str(fleet), isolation_level=None)) as conn:
        conn.execute("UPDATE fleet_events SET count = count + 1 WHERE seq = 3")
    replies, _, _ = run_server([call("veritas_chain_status", {}, 1)], "--db", str(fleet), "--root", str(tmp_path))
    assert payload(replies[0])["status"] == "CHAIN_TAMPERED" and payload(replies[0])["first_bad_seq"] == 3


# ------------------------------------------------------------------------------------------------ protocol hygiene
def test_protocol_errors_are_json_rpc_and_the_session_survives(tmp_path):
    replies, _, code = run_server(["{not json", json.dumps([1, 2]), rpc("no/such/method", {}, 7), rpc("tools/call", {"name": "nope"}, 8),
                                   call("veritas_scan_text", {"text": 5}, 9), json.dumps({"jsonrpc": "2.0", "id": {"x": 1}, "method": "ping"}), rpc("ping", {}, 10)], "--root", str(tmp_path))
    assert code == 0
    assert replies[0]["error"]["code"] == -32700 and replies[0]["id"] is None
    assert replies[1]["error"]["code"] == -32600
    assert replies[2]["id"] == 7 and replies[2]["error"]["code"] == -32601
    assert replies[3]["error"]["code"] == -32602 and replies[4]["error"]["code"] == -32602
    assert replies[5]["error"]["code"] == -32600 and replies[6] == {"jsonrpc": "2.0", "id": 10, "result": {}}


def test_scan_without_db_chain_without_db_and_oversized_text_are_tool_errors_not_crashes(tmp_path):
    replies, _, _ = run_server([call("veritas_chain_status", {}, 1), call("veritas_scan_text", {"text": "x" * (mcp_server.MAX_TEXT + 1)}, 2), call("veritas_scan_text", {"text": ""}, 3)], "--root", str(tmp_path))
    assert replies[0]["result"]["isError"] is True and "no --db" in payload(replies[0])["error"]
    assert replies[1]["result"]["isError"] is True
    assert payload(replies[2]) == {"categories": {}, "chars": 0, "high_risk": False, "preview": "", "preview_truncated": False, "total": 0}


def test_scan_text_writes_nothing_to_disk(tmp_path):
    before = sorted(p.name for p in tmp_path.iterdir())
    run_server([call("veritas_scan_text", {"text": TEXT}, 1)], "--root", str(tmp_path), cwd=tmp_path)
    assert sorted(p.name for p in tmp_path.iterdir()) == before


# ------------------------------------------------------------------------------------------------ aegis tool: traversal and secret refusal
@pytest.mark.parametrize("bad", ["../aegis.lock.json", "..\\aegis.lock.json", "sub/../../aegis.lock.json", "C:/Windows/win.ini", "/etc/passwd", "\\\\host\\share\\x", ".env", ".env.local", "secrets/aegis.lock.json", "a/secrets/x.json", "server.key", "x\x00.json"])
def test_the_aegis_tool_refuses_traversal_absolute_paths_and_secret_files(tmp_path, bad):
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / "aegis.lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / ".env").write_text("TOKEN=1", encoding="utf-8")
    replies, _, _ = run_server([call("veritas_verify_aegis_sig", {"lock": bad}, 1)], "--root", str(tmp_path))
    assert replies[0]["result"]["isError"] is True, replies
    assert "TOKEN" not in json.dumps(replies)


def test_the_aegis_tool_reads_only_public_keys_and_only_inside_root(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    write_lock(root / "aegis.lock.json")
    marker = "PRIVATE " + "KEY"  # assembled so the test source itself carries no private-key block
    (root / "private.pem").write_text(f"-----BEGIN {marker}-----\nAAAA\n-----END {marker}-----\n", encoding="utf-8")
    (root / "notkey.pem").write_text("hello", encoding="utf-8")
    write_lock(tmp_path / "outside.lock.json")
    (root / "sig.json").write_text("{}", encoding="utf-8")
    cases = [{"lock": "aegis.lock.json", "sig": "sig.json", "pubkey": "private.pem"}, {"lock": "aegis.lock.json", "sig": "sig.json", "pubkey": "notkey.pem"},
             {"lock": "../outside.lock.json"}]
    replies, _, _ = run_server([call("veritas_verify_aegis_sig", args, i) for i, args in enumerate(cases, 1)], "--root", str(root))
    assert all(r["result"]["isError"] is True for r in replies)
    assert "PUBLIC KEY" in payload(replies[0])["error"] and "AAAA" not in json.dumps(replies)
    plain, _, _ = run_server([call("veritas_verify_aegis_sig", {}, 1)], "--root", str(root))
    assert payload(plain[0])["status"] == "VERIFIED" and payload(plain[0])["signature_checked"] is False


def test_a_tampered_lock_or_wrong_signature_is_reported_not_raised(tmp_path):
    lock = write_lock(tmp_path / "aegis.lock.json")
    d, _ = keypair(tmp_path, "vendor")
    _, other_pub = keypair(tmp_path, "other")
    sign_lock(lock, d, tmp_path / "aegis.lock.sig")
    replies, _, _ = run_server([call("veritas_verify_aegis_sig", {"sig": "aegis.lock.sig", "pubkey": other_pub.name}, 1)], "--root", str(tmp_path))
    assert payload(replies[0])["status"] == "TAMPERED"


def test_a_notification_gets_no_reply_and_the_server_source_is_stdlib_only_without_a_shell():
    context = mcp_server.Context(None, ROOT)
    assert mcp_server.dispatch({"jsonrpc": "2.0", "method": "notifications/initialized"}, context) is None
    source = (ROOT / "veritas_gate" / "mcp_server.py").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(import|from)\s+(socket|http|urllib|requests|asyncio|subprocess)\b", source, re.MULTILINE) and "shell=True" not in source


# ------------------------------------------------------------------------------------------------ pilot-kit
def test_pilot_kit_writes_a_sealed_pack_that_verifies_and_is_deterministic(tmp_path, capsys):
    out = tmp_path / "pack"
    assert main(["pilot-kit", "--company", "Acme A.Ş.", "--out-dir", str(out), "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert sorted(p.name for p in out.iterdir()) == ["it_quickstart.md", "pilot_manifest.json", "pilot_overview_a4.html"]
    manifest = json.loads((out / "pilot_manifest.json").read_text(encoding="utf-8"))
    assert manifest["seal"] == shown["seal"] and re.fullmatch(r"[0-9a-f]{64}", manifest["seal"]) and manifest["pack_id"] in (out / "pilot_overview_a4.html").read_text(encoding="utf-8")
    assert pilot_kit.verify(out) == {"ok": True, "problems": []}
    first = {p.name: p.read_bytes() for p in out.iterdir()}
    assert main(["pilot-kit", "--company", "Acme A.Ş.", "--out-dir", str(out)]) == 0
    assert {p.name: p.read_bytes() for p in out.iterdir()} == first
    (out / "it_quickstart.md").write_text("changed", encoding="utf-8")
    assert pilot_kit.verify(out) == {"ok": False, "problems": ["it_quickstart.md"]}
    manifest["company"] = "Other"
    (out / "pilot_manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert "seal" in pilot_kit.verify(out)["problems"]


def test_a_hostile_company_name_is_escaped_in_every_file(tmp_path):
    out = tmp_path / "pack"
    assert main(["pilot-kit", "--company", HOSTILE, "--out-dir", str(out)]) == 0
    page = (out / "pilot_overview_a4.html").read_text(encoding="utf-8")
    quick = (out / "it_quickstart.md").read_text(encoding="utf-8")
    assert HOSTILE not in page and "<script" not in page.lower() and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert HOSTILE not in quick and "<script" not in quick.lower() and "&lt;script&gt;" in quick
    assert pilot_kit.verify(out)["ok"]
    main(["pilot-kit", "--company", "Acme", "--out-dir", str(tmp_path / "benign")])
    expected_tags = _tags((tmp_path / "benign" / "pilot_overview_a4.html").read_text(encoding="utf-8"))
    for hostile in ('"><img src=x onerror=alert(1)>', "</title><script>1</script>", "a' onmouseover='x", "<svg/onload=alert(1)>"):
        main(["pilot-kit", "--company", hostile, "--out-dir", str(tmp_path / "h")])
        text = (tmp_path / "h" / "pilot_overview_a4.html").read_text(encoding="utf-8")
        assert _tags(text) == expected_tags, hostile  # the browser's own parser sees exactly the same tags and attributes as for a benign name


def test_the_page_has_no_script_no_cdn_no_style_attribute_and_no_external_file(tmp_path):
    out = tmp_path / "pack"
    main(["pilot-kit", "--company", "Acme", "--out-dir", str(out)])
    page = (out / "pilot_overview_a4.html").read_text(encoding="utf-8")
    assert not re.search(r"<script|https?://|<link\b|@import|@font-face|<img\b|<iframe\b|\sstyle\s*=|\ssrc\s*=|<form\b|onclick=", page, re.IGNORECASE)
    assert page.count("<style>") == 1 and "default-src 'none'" in page and 'lang="tr"' in page and "@page" in page


@pytest.mark.parametrize("bad", ["../escape", "a/../../escape", "a\\..\\escape", "secrets/pack", ".git/pack", "x\x00y", " "])
def test_pilot_kit_refuses_traversal_secret_folders_and_bad_names(tmp_path, bad, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    assert main(["pilot-kit", "--company", "Acme", "--out-dir", bad]) == 1
    assert "error:" in capsys.readouterr().err and not any(tmp_path.parent.glob("escape"))


@pytest.mark.parametrize("company", ["", "   ", "x" * 81, "a\x00b", "a\u202eb", "a\nb\x07"])
def test_pilot_kit_refuses_empty_oversized_and_control_character_company_names(tmp_path, company, capsys):
    assert main(["pilot-kit", "--company", company, "--out-dir", str(tmp_path / "p")]) == 1
    assert "error:" in capsys.readouterr().err and not (tmp_path / "p").exists()


def test_pilot_kit_refuses_a_file_in_place_of_the_folder(tmp_path, capsys):
    blocker = tmp_path / "blocker"
    blocker.write_text("x", encoding="utf-8")
    assert main(["pilot-kit", "--company", "Acme", "--out-dir", str(blocker)]) == 1
    assert "not a folder" in capsys.readouterr().err


# ------------------------------------------------------------------------------------------------ live Chromium: Vitrin v3.4 on the A4 page
@pytest.fixture(scope="module")
def vitrin_root(tmp_path_factory) -> Path:
    given = os.environ.get("VERITAS_VITRIN_ROOT")
    if given and (Path(given) / "tools" / "vitrin_v3").is_dir():
        return Path(given)
    source = Path.home() / "AI_COMPANY"
    target = tmp_path_factory.mktemp("vitrin")
    archive = target / "ai.tar"
    made = subprocess.run(["git", "-C", str(source), "archive", "--format=tar", "-o", str(archive), VITRIN_REV, "tools", "core"], capture_output=True, timeout=300, check=False)
    if made.returncode != 0:
        pytest.skip(f"Vitrin v3.4 source {VITRIN_REV} is not reachable (set VERITAS_VITRIN_ROOT to an extracted copy)")
    with tarfile.open(archive) as bundle:
        bundle.extractall(target / "src", filter="data")
    return target / "src"


def test_vitrin_v34_scores_the_pilot_overview_95_or_better_under_the_report_profile(tmp_path, vitrin_root):
    out = tmp_path / "pack"
    assert main(["pilot-kit", "--company", "Acme A.Ş.", "--out-dir", str(out)]) == 0
    done = subprocess.run([sys.executable, "-B", "-m", "tools.vitrin_v3", "audit", str(out / "pilot_overview_a4.html"), "--profile", "report", "--allow-local", "--json"],
                          cwd=vitrin_root, capture_output=True, timeout=300, check=False, env={**os.environ, "PYTHONPATH": str(vitrin_root)})
    result = json.loads(done.stdout.decode("utf-8"))
    assert result["status"] == "OK" and result["profile"] == "report" and result["verdict"] == "PASS" and result["score"] >= 95, result
    assert result["external_hosts"] == [] and result["hard_penalty"] == 0
