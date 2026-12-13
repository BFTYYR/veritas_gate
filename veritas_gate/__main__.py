"""VERITAS-GATE command line: serve | install | uninstall | sanitize | clipboard | clipboard-watch | setup-env | verify-chain | doctor | export-report | config-snippets | mcp-wrap."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import sqlite3
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

from veritas_gate import __version__, launcher, mcp_server, pilot_kit, setup_env, snippets
from veritas_gate.airlock import file_airlock, vault_crypto
from veritas_gate.airlock.clipboard_guard import ClipboardGuard, WindowsClipboard
from veritas_gate.airlock.clipboard_watchdog import ALERT_ONLY, AUDIT_ONLY, AUTO_MASK, ClipboardWatchdog, WindowsClipboardPort
from veritas_gate.audit import aegis_sig, chain, compliance_report, shadow_report, siem_export, siem_exporter, support_bundle
from veritas_gate.audit.audit_mode import AuditSink, clean_label, default_audit_path
from veritas_gate.audit.ledger import MODES, Ledger
from veritas_gate.bench import latency_bench
from veritas_gate.collector import fleet_report
from veritas_gate.collector import server as collector_server
from veritas_gate.collector.client import CollectorClient
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, tokenize_text
from veritas_gate.installer import embed_builder, windows_installer
from veritas_gate.licensing import offline_license
from veritas_gate.mcp_guard.stdio_proxy import McpGuard, run_wrap
from veritas_gate.pack import context_packer
from veritas_gate.policy.profiles import EXIT_BAD_PROFILE, PROFILE_NAMES, ProfileError, get_profile
from veritas_gate.policy.rules import PolicyError, PolicyRules
from veritas_gate.proxy.llm_proxy import ProxyConfig, serve

EXIT_OK, EXIT_ERROR, EXIT_TAMPER = 0, 1, 2
EXIT_LICENSE = 2
MODE_ALIASES = {"audit-only": "AUDIT_ONLY", "enforce": "BLOCK_ON_LEAK"}
PASSWORD_ENV = "VERITAS_VAULT_PASSWORD"


def _ledger(args: argparse.Namespace) -> Ledger:
    return Ledger(args.ledger) if args.ledger else Ledger()


def _read_input(args: argparse.Namespace) -> str:
    if args.text is not None:
        return args.text
    if args.file:
        return Path(args.file).read_text(encoding="utf-8")
    return sys.stdin.read()


def _license_gate(args: argparse.Namespace, needed: set[str]) -> int | None:
    """None unless --require-license was given. Then the license must verify offline and its tier must cover `needed`; otherwise exit 2."""
    path = getattr(args, "require_license", None)
    if not path:
        return None
    try:
        keys = offline_license.load_public_keys(getattr(args, "pub_key", None))
    except (OSError, ValueError):
        print("license refused: the public key could not be read", file=sys.stderr)
        return EXIT_LICENSE
    result = offline_license.verify_token(offline_license.read_token(path), keys)
    message = offline_license.check_features(result, needed)
    if message:
        print(message, file=sys.stderr)
        return EXIT_LICENSE
    return None


def cmd_license(args: argparse.Namespace) -> int:
    try:
        keys = offline_license.load_public_keys(args.pub_key)
    except (OSError, ValueError):
        print("license refused: the public key could not be read", file=sys.stderr)
        return EXIT_ERROR
    if args.action == "verify":
        if not args.token:
            print("license verify needs a token or a file", file=sys.stderr)
            return EXIT_ERROR
        result = offline_license.verify_token(offline_license.read_token(args.token), keys)
    else:
        path = Path(args.license) if args.license else offline_license.default_license_path()
        if not path.is_file():
            print(json.dumps({"valid": False, "code": "NO_LICENSE", "tier": None, "exp": None, "seats": None, "features": []}))
            return EXIT_OK
        result = offline_license.verify_token(offline_license.read_token(str(path)), keys)
    print(json.dumps(offline_license.status_summary(result), ensure_ascii=False))
    return EXIT_OK if result["valid"] or args.action == "status" else EXIT_LICENSE


def cmd_serve(args: argparse.Namespace) -> int:
    credential = args.token or os.environ.get("VERITAS_GATE_TOKEN") or None
    policy_path = Path(args.policy) if args.policy else (Path("veritas_policy.json") if Path("veritas_policy.json").is_file() else None)
    try:
        rules = PolicyRules.load(policy_path) if policy_path else None
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    try:
        profile = get_profile(args.profile)
    except ProfileError as exc:
        print(f"profile error: {exc}", file=sys.stderr)
        return EXIT_BAD_PROFILE
    chosen = args.mode or profile.mode or "REDACT_FORWARD"  # an explicit flag beats the profile
    mode = MODE_ALIASES.get(chosen, chosen)
    wanted = args.redaction_mode or (None if args.token_mode != "token" else profile.redaction)
    token_mode = {"mask": "token", "fpe": "fpe"}[wanted] if wanted else args.token_mode
    needs = {"audit-only" if mode == "AUDIT_ONLY" else "enforce"} | ({"fpe"} if token_mode == "fpe" else set()) | ({"profiles"} if profile.name != "default" else set())
    denied = _license_gate(args, needs | ({"aegis-seal"} if args.aegis_lock else set()))
    if denied is not None:
        return denied
    sink = AuditSink(args.audit_db, rules, enterprise_kinds=True, kinds=profile.kinds) if mode == "AUDIT_ONLY" else None
    config = ProxyConfig(host=args.host, port=args.port, mode=mode, token=credential, token_mode=token_mode,
                         ledger_path=Path(args.ledger) if args.ledger else None, fail_closed=not args.fail_open, policy=rules, audit_sink=sink,
                         profile=profile.name, aegis_lock=Path(args.aegis_lock) if args.aegis_lock else None,
                         aegis_sig=Path(args.aegis_sig) if args.aegis_sig else None, aegis_pub_key=Path(args.aegis_pub_key) if args.aegis_pub_key else None,
                         audit_db_path=Path(args.audit_db) if args.audit_db else default_audit_path())
    if sink is not None:
        print(f"audit-only: nothing is blocked or changed; counts and fingerprints go to {sink.path}", file=sys.stderr)
    sender = None
    if args.collector_url:  # opt-in only: without --collector-url no collector object exists and no request is ever made
        try:
            sender = CollectorClient(args.collector_url, os.environ.get(args.collector_token_env, ""), config.audit_db_path, endpoint_id=args.endpoint_id or clean_label(socket.gethostname(), "endpoint"),
                                     department=args.department, profile=profile.name, aegis_status=lambda: aegis_sig.inspect_signed(config.aegis_lock, config.aegis_sig, config.aegis_pub_key)["status"], ca_path=args.collector_ca)
        except ValueError as exc:
            print(f"collector refused: {exc}", file=sys.stderr)
            return EXIT_ERROR
        config.collector = sender
        sender.start()
    try:
        serve(config)
    finally:
        if sender is not None:
            sender.stop()
    return EXIT_OK


def cmd_collector_serve(args: argparse.Namespace) -> int:
    return collector_server.serve_collector(args.host, args.port, args.db, args.token_env, args.tls_cert, args.tls_key)


def cmd_fleet_report(args: argparse.Namespace) -> int:
    if not Path(args.db).is_file():
        print(f"no fleet database at {args.db}; run `collector-serve` and let endpoints report first", file=sys.stderr)
        return EXIT_ERROR
    out, seal, summary = fleet_report.build(args.db, args.out)
    print(json.dumps({"report": str(out), "endpoints": summary["endpoints"], "score": summary["score"], "seal_sha256": seal, "file_sha256": hashlib.sha256(out.read_bytes()).hexdigest()}))
    return EXIT_OK


def cmd_audit_report(args: argparse.Namespace) -> int:
    try:
        profile = get_profile(args.profile)
    except ProfileError as exc:
        print(f"profile error: {exc}", file=sys.stderr)
        return EXIT_BAD_PROFILE
    denied = _license_gate(args, {"a4-report"} | ({"profiles"} if profile.name != "default" else set()) | ({"aegis-seal"} if args.aegis_lock else set()))
    if denied is not None:
        return denied
    db = Path(args.db) if args.db else default_audit_path()
    if not db.is_file():
        print(f"no audit database at {db}; run `serve --mode audit-only` first", file=sys.stderr)
        return EXIT_ERROR
    lock = aegis_sig.inspect_signed(args.aegis_lock, args.aegis_sig, args.aegis_pub_key)
    out, seal = shadow_report.build(db, args.out, days=args.days, supply_chain=lock)
    print(json.dumps({"report": str(out), "days": args.days, "profile": profile.name, "supply_chain": lock["status"], "seal_sha256": seal, "file_sha256": hashlib.sha256(out.read_bytes()).hexdigest()}, ensure_ascii=False))
    return EXIT_OK


def cmd_sanitize(args: argparse.Namespace) -> int:
    vault = SessionVault(args.token_mode)
    original = _read_input(args)
    result = tokenize_text(original, vault)
    if args.json:
        print(json.dumps({"sanitized": result.text, "counts": result.counts, "round_trip_ok": detokenize_text(result.text, vault) == original}, ensure_ascii=False))
    else:
        sys.stdout.write(result.text)
        print(f"\n[veritas-gate] {sum(result.counts.values())} value(s) tokenized: {json.dumps(result.counts)}", file=sys.stderr)
    return EXIT_OK


def cmd_clipboard(args: argparse.Namespace) -> int:
    try:
        backend = WindowsClipboard()
    except OSError as exc:
        print(f"clipboard unavailable: {exc}", file=sys.stderr)
        return EXIT_ERROR
    guard = ClipboardGuard(backend, vault=SessionVault(args.token_mode), ledger=_ledger(args))
    if args.action == "mask":
        result = guard.mask_clipboard()
        print(json.dumps({"changed": result.changed, "counts": result.counts, "history_purged": result.history_purged}))
        return EXIT_OK
    deadline = time.monotonic() + args.seconds if args.seconds else None
    print("watching the clipboard (Ctrl+C to stop): sensitive text is masked, our own tokens are restored", file=sys.stderr)
    try:
        while deadline is None or time.monotonic() < deadline:
            result = guard.step()
            if result.changed:
                print(json.dumps({"changed": True, "counts": result.counts}))
            time.sleep(args.interval)
    except KeyboardInterrupt:
        pass
    return EXIT_OK


WATCH_CHOICES = {"auto-mask": AUTO_MASK, "audit": AUDIT_ONLY, "alert": ALERT_ONLY}


def _clipboard_port() -> WindowsClipboardPort:
    return WindowsClipboardPort()


def _env_backend() -> setup_env.EnvBackend:
    return setup_env.WindowsUserEnv()


def cmd_clipboard_watch(args: argparse.Namespace) -> int:
    try:
        port = _clipboard_port()
    except OSError as exc:
        print(f"clipboard unavailable: {exc}", file=sys.stderr)
        return EXIT_ERROR
    watchdog = ClipboardWatchdog(port, mode=WATCH_CHOICES[args.mode], ledger=_ledger(args), interval_ms=args.interval_ms,
                                 vault_dir=Path(args.vault_dir) if args.vault_dir else None, vault_password=os.environ.get(PASSWORD_ENV))
    if args.once:
        event = watchdog.poll_once()
        print(json.dumps({"event": event.as_dict() if event else None, "mode": watchdog.mode}, ensure_ascii=False))
        return EXIT_OK
    print(f"clipboard watchdog on ({watchdog.mode}, every {args.interval_ms} ms); Ctrl+C to stop", file=sys.stderr)
    watchdog.run_for(args.seconds)
    print(json.dumps({"mode": watchdog.mode, "events_total": watchdog.status()["events_total"]}), file=sys.stderr)
    return EXIT_OK


def cmd_setup_env(args: argparse.Namespace) -> int:
    backup = Path(args.backup_path) if args.backup_path else setup_env.default_backup_path()
    action = "revert" if args.revert else "apply"
    try:
        backend = _env_backend()
        if args.apply or args.revert:
            result = setup_env.revert(backend, backup) if args.revert else setup_env.apply(backend, backup)
        else:
            result = setup_env.plan(backend, backup, "apply")
    except (setup_env.SetupError, OSError) as exc:
        print(f"setup-env refused: {exc}", file=sys.stderr)
        return EXIT_ERROR
    dry_run = not (args.apply or args.revert)
    if args.json:
        print(json.dumps({**result, "action": action if not dry_run else "apply", "dry_run": dry_run}, ensure_ascii=False, indent=2))
    else:
        print(setup_env.render_text(result, dry_run=dry_run))
    return EXIT_OK


def cmd_pack(args: argparse.Namespace) -> int:
    denied = _license_gate(args, {"pack"} | ({"fpe"} if args.redaction_mode == "fpe" else set()))
    if denied is not None:
        return denied
    try:
        code, outcome = context_packer.run(args.target, args.out, args.map_out, args.max_tokens, args.redaction_mode, args.strict)
    except (context_packer.PackError, OSError) as exc:
        print(f"pack error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if code != EXIT_OK:
        print(outcome, file=sys.stderr)
        return code
    print(json.dumps({"out": args.out, "map_out": args.map_out, **outcome}, ensure_ascii=False))
    return EXIT_OK


def _run_key_backend() -> windows_installer.RunKeyBackend:
    return windows_installer.WindowsRunKey()


def _emit_install(result: dict, args: argparse.Namespace, *, dry_run: bool) -> None:
    print(json.dumps({**result, "dry_run": dry_run}, ensure_ascii=False, indent=2) if args.json else windows_installer.render_text(result, dry_run=dry_run))


def cmd_install(args: argparse.Namespace) -> int:
    try:
        options = windows_installer.build_options(args.install_dir, args.mode, args.profile, args.redaction_mode, args.port, args.autostart)
        backend = _run_key_backend() if (args.autostart and args.apply) else None
        result = windows_installer.apply_install(options, backend) if args.apply else windows_installer.plan_install(options)
    except (windows_installer.InstallerError, OSError) as exc:
        print(f"install refused: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _emit_install(result, args, dry_run=not args.apply)
    return EXIT_OK


def cmd_uninstall(args: argparse.Namespace) -> int:
    try:
        install_dir = windows_installer.validate_install_dir(args.install_dir)
        backend = _run_key_backend()
        result = windows_installer.apply_uninstall(install_dir, backend, args.purge_data) if args.apply else windows_installer.plan_uninstall(install_dir, backend, args.purge_data)
    except (windows_installer.InstallerError, OSError) as exc:
        print(f"uninstall refused: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _emit_install(result, args, dry_run=not args.apply)
    return EXIT_OK


def _verify_fleet_chain(args: argparse.Namespace) -> int:
    """verify-chain --db <fleet.db>: CHAIN_VALID (exit 0), CHAIN_TAMPERED (exit 2, with the exact seq) or CHAIN_UNINITIALIZED (exit 1, pre-v3.9 database)."""
    try:
        result = chain.verify(args.db, args.anchor)
    except (OSError, ValueError, sqlite3.DatabaseError) as exc:
        print(f"verify-chain: {exc}", file=sys.stderr)
        return EXIT_ERROR
    document = result.as_dict()
    if args.json:
        print(json.dumps(document, ensure_ascii=False, sort_keys=True))
    else:
        where = f" at seq {result.first_bad_seq} (row id {result.first_bad_id})" if result.status == chain.TAMPERED and result.first_bad_seq is not None else ""
        print(f"{result.status} · {result.count} entries · tip {result.tip_hash[:16]}{where}{(' · ' + result.reason) if result.reason else ''}")
    return {chain.VALID: EXIT_OK, chain.TAMPERED: EXIT_TAMPER}.get(result.status, EXIT_ERROR)


def cmd_verify_chain(args: argparse.Namespace) -> int:
    if args.db:
        return _verify_fleet_chain(args)
    result = _ledger(args).verify_chain(args.anchor)
    print(json.dumps({"status": result.status, "entries": result.entries, "head_hash": result.head_hash,
                      "first_bad_seq": result.first_bad_seq, "reason": result.reason}))
    return EXIT_OK if result.ok else EXIT_TAMPER


def _free_port(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        return probe.connect_ex((host, port)) != 0


def _repo_state() -> dict:
    """Status of the git hook and cartridge when running from a checkout; a packaged copy has neither and that is fine."""
    root = Path(__file__).resolve().parents[1]
    checkout = (root / ".git").exists()
    return {"checkout": checkout, "root": str(root), "pre_push_hook": (root / ".git" / "hooks" / "pre-push").is_file() if checkout else None,
            "cartridge": (root / ".ai_company_cartridge.json").is_file()}


def _policy_state(path: str | None) -> dict:
    target = Path(path) if path else Path("veritas_policy.json")
    if not target.is_file():
        return {"path": str(target), "present": False, "valid": True, "detail": "no policy file: built-in defaults"}
    try:
        PolicyRules.load(target)
    except (PolicyError, OSError) as exc:
        return {"path": str(target), "present": True, "valid": False, "detail": str(exc)}
    return {"path": str(target), "present": True, "valid": True, "detail": "valid"}


def _wal_state(path: Path) -> dict:
    try:
        with closing(sqlite3.connect(path)) as conn:
            mode = str(conn.execute("PRAGMA journal_mode").fetchone()[0]).lower()
    except sqlite3.Error as exc:
        return {"journal_mode": None, "wal": False, "detail": str(exc)}
    return {"journal_mode": mode, "wal": mode == "wal", "detail": mode}


def _license_summary() -> dict:
    """Installed license, summarised without the token, organisation or key (a missing license is a normal state)."""
    path = offline_license.default_license_path()
    if not path.is_file():
        return {"valid": False, "code": "NO_LICENSE", "tier": None, "exp": None, "seats": None, "features": []}
    try:
        keys = offline_license.load_public_keys(None)
    except (OSError, ValueError):
        keys = {}
    return offline_license.status_summary(offline_license.verify_token(offline_license.read_token(str(path)), keys))


def _doctor_collect(args: argparse.Namespace) -> tuple[list[tuple[str, bool, str]], bool, dict]:
    checks: list[tuple[str, bool, str]] = [("python >= 3.12", sys.version_info >= (3, 12), sys.version.split()[0])]
    ledger = _ledger(args)
    chain = ledger.verify_chain()
    wal = _wal_state(ledger.path)
    policy = _policy_state(args.policy)
    repo = _repo_state()
    port_free = _free_port("127.0.0.1", args.port)
    checks.append(("ledger writable", os.access(ledger.path.parent, os.W_OK), str(ledger.path)))
    checks.append(("ledger chain intact", chain.ok, f"{chain.entries} entries, {chain.status}"))
    checks.append(("sqlite WAL", wal["wal"], wal["detail"]))
    checks.append(("port free", port_free, f"127.0.0.1:{args.port}"))
    checks.append(("policy valid", policy["valid"], policy["detail"]))
    hook = "n/a (packaged copy)" if not repo["checkout"] else ("pre-push hook installed" if repo["pre_push_hook"] else "pre-push hook missing")
    checks.append(("git hook", repo["pre_push_hook"] is not False, hook))
    with tempfile.TemporaryDirectory() as scratch:
        with Ledger(Path(scratch) / "probe.db") as probe:
            probe.append(session_id="doctor", provider="cli", mode="AUDIT_ONLY", counts={}, action="ALLOWED")
            checks.append(("ledger round trip", probe.verify_chain().ok, "append + verify"))
    try:
        WindowsClipboard()
        checks.append(("clipboard backend", True, "windows"))
    except OSError as exc:
        checks.append(("clipboard backend", False, str(exc)))
    external = support_bundle.external_dependencies()
    fpe = support_bundle.fpe_self_check()
    license_info = _license_summary()
    checks.append(("external dependencies", not external, "0" if not external else ", ".join(external)))
    checks.append(("fpe self-check", fpe["ok"], fpe["detail"]))
    checks.append(("license", True, f"{license_info['code']}" + (f" ({license_info['tier']})" if license_info["tier"] else "")))
    healthy = all(ok for _, ok, _ in checks)
    payload = {"verdict": "PASS" if healthy else "FAIL", "version": __version__,
               "checks": [{"name": name, "ok": ok, "detail": detail} for name, ok, detail in checks],
               "port": {"number": args.port, "free": port_free}, "sqlite": wal,
               "chain": {"status": chain.status, "ok": chain.ok, "entries": chain.entries, "head_hash": chain.head_hash},
               "policy": policy, "hooks": repo, "dependencies": {"external": external, "count": len(external)}, "fpe": fpe, "license": license_info}
    return checks, healthy, payload


def cmd_doctor(args: argparse.Namespace) -> int:
    checks, healthy, payload = _doctor_collect(args)
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return EXIT_OK if healthy else EXIT_ERROR
    width = max(len(name) for name, _, _ in checks)
    for name, ok, detail in checks:
        print(f"{'PASS' if ok else 'FAIL'}  {name:<{width}}  {detail}")
    return EXIT_OK if healthy else EXIT_ERROR


def cmd_web_panel(args: argparse.Namespace) -> int:
    return launcher.run_web_panel(args.port, Path(args.data_dir), open_browser=not args.no_browser, seconds=args.seconds)


def cmd_build_standalone(args: argparse.Namespace) -> int:
    return embed_builder.main_build(args.python_embed_dir, args.out)


def cmd_support_bundle(args: argparse.Namespace) -> int:
    """One zip for the vendor: counters and health only. Doctor details (paths, hashes) are dropped before bundling."""
    checks, _healthy, payload = _doctor_collect(args)
    safe = {"verdict": payload["verdict"], "version": payload["version"], "checks": [{"name": name, "ok": ok} for name, ok, _ in checks],
            "chain": {"status": payload["chain"]["status"], "ok": payload["chain"]["ok"], "entries": payload["chain"]["entries"]},
            "dependencies": payload["dependencies"], "fpe": payload["fpe"], "sqlite": {"wal": payload["sqlite"]["wal"]}}
    files = support_bundle.build_files(safe, payload["license"], Path(args.db) if args.db else default_audit_path(), Path(args.config) if args.config else None)
    out = support_bundle.write_bundle(Path(args.out), files)
    print(json.dumps({"bundle": str(out), "files": sorted(files), "bytes": out.stat().st_size, "doctor": safe["verdict"]}, ensure_ascii=False))
    return EXIT_OK


def cmd_export_report(args: argparse.Namespace) -> int:
    report = compliance_report.build_report(_ledger(args))
    text = compliance_report.render_html(report) if args.format == "html" else compliance_report.render_json(report)
    if args.out:
        target = Path(args.out)
        target.parent.mkdir(parents=True, exist_ok=True)
        scratch = target.with_suffix(target.suffix + ".tmp")
        scratch.write_text(text, encoding="utf-8")
        os.replace(scratch, target)
        print(f"report written: {target}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return EXIT_OK


def _write_atomic(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    scratch = target.with_name(target.name + ".tmp")
    scratch.write_bytes(data)
    os.replace(scratch, target)


def cmd_sanitize_file(args: argparse.Namespace) -> int:
    ledger, source = _ledger(args), Path(args.input)
    try:
        rules = PolicyRules.load(args.policy) if args.policy else None
        vault = SessionVault(args.token_mode)
        result = file_airlock.sanitize_file_bytes(source.read_bytes(), source.name, vault, rules)
        stored = file_airlock.save_vault(vault, file_airlock.vault_dir(args.vault_dir), scheme=args.scheme, password=os.environ.get(PASSWORD_ENV), ttl_hours=args.ttl_hours)
    except (file_airlock.AirlockError, vault_crypto.VaultError, PolicyError) as exc:
        file_airlock.record_rejection(ledger, mode="REDACT_FORWARD", code=getattr(exc, "code", "POLICY_ERROR"), session_id=SessionVault().session_id)
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not file_airlock.record_file_event(ledger, mode="REDACT_FORWARD", session_id=result.session_id, kind=result.kind, counts=result.entity_counts, action="FILE_MASKED"):
        print("error: the audit ledger could not be written; nothing was released", file=sys.stderr)
        return EXIT_ERROR
    _write_atomic(Path(args.out), result.data)
    print(json.dumps({"out": args.out, "session_id": result.session_id, "kind": result.kind, "entity_counts": result.entity_counts, "vault_file": str(stored),
                      "vault_scheme": args.scheme or vault_crypto.default_scheme(), "vault_ttl_hours": args.ttl_hours}, ensure_ascii=False))
    return EXIT_OK


def cmd_unmask_file(args: argparse.Namespace) -> int:
    ledger, source = _ledger(args), Path(args.input)
    try:
        vault, stored = file_airlock.load_vault(args.session, file_airlock.vault_dir(args.vault_dir), password=os.environ.get(PASSWORD_ENV))
        result = file_airlock.unmask_file_bytes(source.read_bytes(), source.name, vault)
    except (file_airlock.AirlockError, vault_crypto.VaultError) as exc:
        file_airlock.record_rejection(ledger, mode="REDACT_FORWARD", code=exc.code, session_id=SessionVault().session_id)
        print(f"refused: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if not file_airlock.record_file_event(ledger, mode="REDACT_FORWARD", session_id=result.session_id, kind=result.kind, counts=result.entity_counts, action="FILE_UNMASKED"):
        print("error: the audit ledger could not be written; nothing was released", file=sys.stderr)
        return EXIT_ERROR
    _write_atomic(Path(args.out), result.data)
    if not args.keep_vault:
        stored.unlink()
    print(json.dumps({"out": args.out, "session_id": result.session_id, "kind": result.kind, "restored": result.entity_counts}, ensure_ascii=False))
    return EXIT_OK


def cmd_vault_purge(args: argparse.Namespace) -> int:
    outcome = vault_crypto.purge(file_airlock.vault_dir(args.vault_dir), expired_only=args.expired_only)
    print(json.dumps({**outcome, "expired_only": args.expired_only}))
    return EXIT_OK


def cmd_export_siem(args: argparse.Namespace) -> int:
    denied = _license_gate(args, {"export-siem"})
    if denied is not None:
        return denied
    if args.db or args.format == "jsonl":
        try:
            if not args.db:
                raise siem_export.SiemExportError("jsonl needs --db <audit_ledger.db>")
            text = siem_export.export(args.db, args.format, get_profile(args.profile).name)
        except (siem_export.SiemExportError, ProfileError) as exc:
            print(f"export-siem refused: {exc}", file=sys.stderr)
            return EXIT_ERROR
    else:
        text, _ = siem_exporter.export(_ledger(args), args.format, __version__)
    if args.out:
        _write_atomic(Path(args.out), text.encode("utf-8"))
        print(f"{args.format} export written: {args.out}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return EXIT_OK


def cmd_bench(args: argparse.Namespace) -> int:
    report = latency_bench.run_benchmark(args.requests, args.seed)
    sys.stdout.write(latency_bench.render_json(report) if args.json else latency_bench.render_text(report))
    return EXIT_OK if report["round_trip_mismatches"] == 0 and report["ledger_chain_ok"] else EXIT_ERROR


def cmd_config_snippets(args: argparse.Namespace) -> int:
    targets = snippets.TARGETS if args.target == "all" else (args.target,)
    for name in targets:
        print(f"### {snippets.LABELS[name]}\n{snippets.render(name, port=args.port)}")
    return EXIT_OK


def cmd_mcp_wrap(args: argparse.Namespace) -> int:
    command = [part for index, part in enumerate(args.command) if not (index == 0 and part == "--")]
    if not command:
        print("usage: veritas_gate mcp-wrap [options] -- <mcp server command>", file=sys.stderr)
        return EXIT_ERROR
    try:
        rules = PolicyRules.load(args.policy) if args.policy else None
    except PolicyError as exc:
        print(f"policy error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    guard = McpGuard(_ledger(args), mode=args.mode, server_name=args.server_name, rules=rules, fail_closed=not args.fail_open)
    extra = (*args.allow_binary, *(rules.allowed_binaries if rules else ()))
    return run_wrap(command, guard, allowed_binaries=tuple(extra))


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    return mcp_server.run(args.db, args.root)


def cmd_pilot_kit(args: argparse.Namespace) -> int:
    try:
        result = pilot_kit.build(args.company, args.out_dir)
    except pilot_kit.PilotKitError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if args.json:
        print(json.dumps(result, ensure_ascii=True, indent=2, sort_keys=True))
    else:
        print(f"pilot pack for {result['company']!r} written: {', '.join(result['paths'])}\nseal {result['seal']}")
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="veritas_gate", description="VERITAS-GATE: local zero-leak LLM privacy proxy")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--ledger", default=None, help="ledger database path (default ~/.veritas_gate/ledger.db)")
    sub = parser.add_subparsers(dest="command", required=True)

    serve_p = sub.add_parser("serve", help="start the proxy and cockpit on 127.0.0.1")
    serve_p.add_argument("--host", default="127.0.0.1", choices=["127.0.0.1", "localhost"])
    serve_p.add_argument("--port", type=int, default=8787)
    serve_p.add_argument("--mode", default=None, choices=[*MODES, *MODE_ALIASES], help="audit-only = AUDIT_ONLY plus the 0-PII audit ledger, enforce = BLOCK_ON_LEAK")
    serve_p.add_argument("--redaction-mode", default=None, choices=["mask", "fpe"], help="mask = «VG:...» tokens (default), fpe = format-preserving fake values")
    serve_p.add_argument("--profile", default="default", help=f"sector policy profile: {', '.join(PROFILE_NAMES)} (an unknown name exits with code {EXIT_BAD_PROFILE})")
    serve_p.add_argument("--aegis-lock", default=None, help="aegis.lock.json to verify read-only (shown as Supply-Chain Lock Status)")
    serve_p.add_argument("--aegis-sig", default=None, help="detached aegis.lock.sig/1 for --aegis-lock (needs --aegis-pub-key; valid = VERIFIED_SIGNED)")
    serve_p.add_argument("--aegis-pub-key", default=None, help="PUBLIC KEY PEM (P-256) that must have signed the lock; a missing or bad signature is TAMPERED")
    serve_p.add_argument("--collector-ca", default=None, help="CA bundle (PEM) used to verify an https:// --collector-url; default: the system trust store")
    serve_p.add_argument("--audit-db", default=None, help="audit-only ledger (default ~/.veritas_gate/audit_ledger.db)")
    serve_p.add_argument("--token", default=None, help="optional local bearer token (or env VERITAS_GATE_TOKEN)")
    serve_p.add_argument("--token-mode", default="token", choices=["token", "fpe"])
    serve_p.add_argument("--policy", default=None, help="veritas_policy.json (default: ./veritas_policy.json if present)")
    serve_p.add_argument("--collector-url", default=None, help="OPT-IN: send 0-PII event counts to this collector (http/https). Off by default: no network request without it")
    serve_p.add_argument("--collector-token-env", default="VERITAS_COLLECTOR_TOKEN", help="name of the environment variable that holds the collector token")
    serve_p.add_argument("--endpoint-id", default=None, help="name of this computer in the fleet (default: host name)")
    serve_p.add_argument("--department", default="unassigned", help="department label sent with the events")
    serve_p.add_argument("--fail-open", action="store_true", help="forward even when screening or the ledger fails (default: fail closed, HTTP 503)")
    serve_p.add_argument("--require-license", default=None, help="VG1. license (token or file) that must cover this command's features; exit 2 otherwise")
    serve_p.add_argument("--pub-key", default=None, help="vendor public key PEM for --require-license (default: $VERITAS_LICENSE_PUBKEY or ~/.veritas_gate/license_pub.pem)")
    serve_p.set_defaults(run=cmd_serve)

    san = sub.add_parser("sanitize", help="tokenize text from --text, --file or stdin")
    san.add_argument("--text")
    san.add_argument("--file")
    san.add_argument("--token-mode", default="token", choices=["token", "fpe"])
    san.add_argument("--json", action="store_true")
    san.set_defaults(run=cmd_sanitize)

    clip = sub.add_parser("clipboard", help="mask the Windows clipboard once, or watch it")
    clip.add_argument("action", choices=["mask", "watch"])
    clip.add_argument("--interval", type=float, default=0.5)
    clip.add_argument("--seconds", type=float, default=0.0, help="stop watching after this many seconds (0 = until Ctrl+C)")
    clip.add_argument("--token-mode", default="token", choices=["token", "fpe"])
    clip.set_defaults(run=cmd_clipboard)

    watch = sub.add_parser("clipboard-watch", help="active clipboard watchdog: detect (and optionally mask) sensitive text the moment it is copied")
    watch.add_argument("--mode", default="auto-mask", choices=list(WATCH_CHOICES))
    watch.add_argument("--interval-ms", type=int, default=400)
    watch.add_argument("--once", action="store_true", help="poll one time and exit")
    watch.add_argument("--seconds", type=float, default=0.0, help="stop after this many seconds (0 = until Ctrl+C)")
    watch.add_argument("--vault-dir", default=None, help="where the encrypted session vault is kept (default ~/.veritas_gate/vaults)")
    watch.set_defaults(run=cmd_clipboard_watch)

    env = sub.add_parser("setup-env", help="point OPENAI_BASE_URL / ANTHROPIC_BASE_URL at the local gate (dry run unless --apply / --revert)")
    mutate = env.add_mutually_exclusive_group()
    mutate.add_argument("--apply", action="store_true", help="back up the two variables, then set them (current user only, no admin)")
    mutate.add_argument("--revert", action="store_true", help="restore the backed-up values exactly")
    env.add_argument("--backup-path", default=None, help="backup JSON (default ~/.veritas_gate/env_backup.json)")
    env.add_argument("--json", action="store_true")
    env.set_defaults(run=cmd_setup_env)

    lc = sub.add_parser("license", help="offline VG1. license: verify a token or file, or show the installed license status")
    lc.add_argument("action", choices=["verify", "status"])
    lc.add_argument("token", nargs="?", default=None, help="token or file (verify)")
    lc.add_argument("--pub-key", default=None, help="vendor public key PEM")
    lc.add_argument("--license", default=None, help="license file for status (default ~/.veritas_gate/license.vg1)")
    lc.set_defaults(run=cmd_license)

    pk = sub.add_parser("pack", help="masked, token-budgeted Markdown context pack of a folder (+ optional offline AST evidence map)")
    pk.add_argument("target", help="folder (or one file) to pack")
    pk.add_argument("--out", required=True, help="Markdown file to write")
    pk.add_argument("--map-out", default=None, help="also write the offline AST import/call evidence map (HTML)")
    pk.add_argument("--max-tokens", type=int, default=context_packer.DEFAULT_TOKENS, help="approximate token budget of the whole pack")
    pk.add_argument("--redaction-mode", default="mask", choices=list(context_packer.REDACTION_MODES))
    pk.add_argument("--strict", action="store_true", help="exit 2 and write nothing if any sensitive value would remain or a forbidden path is targeted")
    pk.add_argument("--require-license", default=None, help="VG1. license (token or file) that must cover this command's features; exit 2 otherwise")
    pk.add_argument("--pub-key", default=None, help="vendor public key PEM for --require-license (default: $VERITAS_LICENSE_PUBKEY or ~/.veritas_gate/license_pub.pem)")
    pk.set_defaults(run=cmd_pack)

    inst = sub.add_parser("install", help="per-user, zero-admin install of the audit pilot (dry run unless --apply)")
    inst_go = inst.add_mutually_exclusive_group()
    inst_go.add_argument("--dry-run", action="store_true", help="print the plan and write nothing (default)")
    inst_go.add_argument("--apply", action="store_true", help="copy the program and write config.json")
    inst.add_argument("--install-dir", default=None, help="default %%LOCALAPPDATA%%\\VeritasGate")
    inst.add_argument("--mode", default="audit-only", help="audit-only (default) or enforce")
    inst.add_argument("--profile", default="default", help=f"sector policy profile: {', '.join(PROFILE_NAMES)}")
    inst.add_argument("--redaction-mode", default="mask", help="mask (default) or fpe")
    inst.add_argument("--port", type=int, default=windows_installer.DEFAULT_PORT, help="loopback port (127.0.0.1 only)")
    inst.add_argument("--autostart", action="store_true", help="start the control panel at logon (HKCU Run value, off by default)")
    inst.add_argument("--json", action="store_true")
    inst.set_defaults(run=cmd_install)

    uninst = sub.add_parser("uninstall", help="remove the program files and the autostart value; your audit data is kept (dry run unless --apply)")
    uninst_go = uninst.add_mutually_exclusive_group()
    uninst_go.add_argument("--dry-run", action="store_true", help="print the plan and change nothing (default)")
    uninst_go.add_argument("--apply", action="store_true")
    uninst.add_argument("--install-dir", default=None)
    uninst.add_argument("--purge-data", action="store_true", help="ALSO delete audit_ledger.db and generated reports (cannot be undone)")
    uninst.add_argument("--json", action="store_true")
    uninst.set_defaults(run=cmd_uninstall)

    rep = sub.add_parser("audit-report", help="one-click A4 Shadow-AI risk report (HTML) from the audit-only ledger; counts only")
    rep.add_argument("--db", default=None, help="audit ledger (default ~/.veritas_gate/audit_ledger.db)")
    rep.add_argument("--out", required=True)
    rep.add_argument("--days", type=int, default=7)
    rep.add_argument("--profile", default="default", help=f"sector policy profile: {', '.join(PROFILE_NAMES)} (an unknown name exits with code {EXIT_BAD_PROFILE})")
    rep.add_argument("--aegis-lock", default=None, help="aegis.lock.json to verify read-only (adds the Supply-Chain Lock Status row)")
    rep.add_argument("--aegis-sig", default=None, help="detached aegis.lock.sig/1 for --aegis-lock (needs --aegis-pub-key; valid = VERIFIED_SIGNED)")
    rep.add_argument("--aegis-pub-key", default=None, help="PUBLIC KEY PEM (P-256) that must have signed the lock; a missing or bad signature is TAMPERED")
    rep.add_argument("--require-license", default=None, help="VG1. license (token or file) that must cover this command's features; exit 2 otherwise")
    rep.add_argument("--pub-key", default=None, help="vendor public key PEM for --require-license (default: $VERITAS_LICENSE_PUBKEY or ~/.veritas_gate/license_pub.pem)")
    rep.set_defaults(run=cmd_audit_report)

    ver = sub.add_parser("verify-chain", help="verify a hash chain (exit 2 on tampering): the audit ledger, or with --db the fleet database (CHAIN_VALID / CHAIN_TAMPERED)")
    ver.add_argument("--anchor", default=None, help="externally kept head/tip hash")
    ver.add_argument("--db", default=None, help="fleet.db written by collector-serve: verify its event chain read-only (default: the audit ledger)")
    ver.add_argument("--json", action="store_true", help="machine-readable result (with --db)")
    ver.set_defaults(run=cmd_verify_chain)

    doc = sub.add_parser("doctor", help="self-check")
    doc.add_argument("--port", type=int, default=8787)
    doc.add_argument("--policy", default=None, help="policy file to validate (default ./veritas_policy.json if present)")
    doc.add_argument("--json", action="store_true", help="machine-readable result")
    doc.set_defaults(run=cmd_doctor)

    cs = sub.add_parser("collector-serve", help="central 0-PII fleet collector (POST /v1/ingest, GET /v1/fleet-summary)")
    cs.add_argument("--host", default="127.0.0.1")
    cs.add_argument("--port", type=int, default=8899)
    cs.add_argument("--db", required=True, help="fleet database (SQLite WAL)")
    cs.add_argument("--token-env", default="VERITAS_COLLECTOR_TOKEN", help="environment variable holding the shared token (at least 16 characters)")
    cs.add_argument("--tls-cert", default=None, help="server certificate chain (PEM): serve HTTPS, TLS 1.2 or newer (needs --tls-key)")
    cs.add_argument("--tls-key", default=None, help="private key (PEM) of --tls-cert; mismatched or missing files exit 2")
    cs.set_defaults(run=cmd_collector_serve)

    fr = sub.add_parser("fleet-report", help="sealed A4 CISO report for the whole fleet from the collector database")
    fr.add_argument("--db", required=True)
    fr.add_argument("--out", required=True)
    fr.set_defaults(run=cmd_fleet_report)

    wp = sub.add_parser("web-panel", help="headless proxy plus the local web cockpit in your browser (no Tk, no window toolkit)")
    wp.add_argument("--port", type=int, default=None, help="loopback port (default: from config.json, else 8787)")
    wp.add_argument("--data-dir", default="data", help="folder for config.json and the ledgers (default ./data)")
    wp.add_argument("--no-browser", action="store_true", help="do not open the browser (tests, servers)")
    wp.add_argument("--seconds", type=float, default=0.0, help="stop after this many seconds (0 = until Ctrl+C)")
    wp.set_defaults(run=cmd_web_panel)

    bs = sub.add_parser("build-standalone", help="zero-Python customer zip from a Windows embeddable Python folder (no network, no admin)")
    bs.add_argument("--python-embed-dir", required=True, help="unpacked python-3.12.x-embed-amd64 folder (python.exe and python3xx._pth)")
    bs.add_argument("--out", required=True, help="output .zip")
    bs.set_defaults(run=cmd_build_standalone)

    sb = sub.add_parser("support-bundle", help="zip of counters and health for the vendor (no PII, no keys, no ledger rows)")
    sb.add_argument("--out", required=True, help="bundle file (.zip)")
    sb.add_argument("--db", default=None, help="audit_ledger.db whose counters are included (default ~/.veritas_gate/audit_ledger.db)")
    sb.add_argument("--config", default=None, help="config.json to include (only mode, profile, redaction_mode and port are kept)")
    sb.add_argument("--port", type=int, default=8787)
    sb.add_argument("--policy", default=None)
    sb.set_defaults(run=cmd_support_bundle, json=False)

    exp = sub.add_parser("export-report", help="KVKK/GDPR summary report (counts only, no secrets)")
    exp.add_argument("--out", default=None)
    exp.add_argument("--format", default="json", choices=["json", "html"])
    exp.set_defaults(run=cmd_export_report)

    sfile = sub.add_parser("sanitize-file", help="mask a .txt/.md/.log/.csv/.json/.xml/.docx/.xlsx file (structure preserved)")
    sfile.add_argument("input")
    sfile.add_argument("--out", required=True)
    sfile.add_argument("--policy", default=None)
    sfile.add_argument("--token-mode", default="token", choices=["token", "fpe"])
    sfile.add_argument("--vault-dir", default=None, help="where the encrypted restore vault is kept (default ~/.veritas_gate/vaults)")
    sfile.add_argument("--scheme", default=None, choices=list(vault_crypto.SCHEMES), help=f"vault encryption (default {vault_crypto.default_scheme()}; the password scheme reads {PASSWORD_ENV})")
    sfile.add_argument("--ttl-hours", type=int, default=vault_crypto.DEFAULT_TTL_HOURS, help="vault lifetime; an expired vault is refused and deleted")
    sfile.set_defaults(run=cmd_sanitize_file)

    ufile = sub.add_parser("unmask-file", help="restore a file masked by sanitize-file, using its session id")
    ufile.add_argument("input")
    ufile.add_argument("--out", required=True)
    ufile.add_argument("--session", required=True)
    ufile.add_argument("--vault-dir", default=None)
    ufile.add_argument("--keep-vault", action="store_true", help="keep the vault file after restoring (default: delete it)")

    purge = sub.add_parser("vault-purge", help="delete stored restore vaults (all, or only the expired ones)")
    purge.add_argument("--expired-only", action="store_true")
    purge.add_argument("--vault-dir", default=None)
    purge.set_defaults(run=cmd_vault_purge)
    ufile.set_defaults(run=cmd_unmask_file)

    siem = sub.add_parser("export-siem", help="export the ledger as OCSF 1.9.0 JSONL or ArcSight CEF (counts and hashes only)")
    siem.add_argument("--format", default="ocsf", choices=["ocsf", "cef", "jsonl"], help="ocsf/cef: hash-chained ledger; with --db: cef or jsonl (ECS) from the audit-only database")
    siem.add_argument("--db", default=None, help="audit_ledger.db from `serve --mode audit-only` (counts and fingerprints only)")
    siem.add_argument("--profile", default="default", help="profile label written into each event (with --db)")
    siem.add_argument("--require-license", default=None, help="VG1. license (token or file) that must cover this command's features; exit 2 otherwise")
    siem.add_argument("--pub-key", default=None, help="vendor public key PEM for --require-license (default: $VERITAS_LICENSE_PUBKEY or ~/.veritas_gate/license_pub.pem)")
    siem.add_argument("--out", default=None)
    siem.set_defaults(run=cmd_export_siem)

    bench = sub.add_parser("bench", help="offline latency benchmark: tokenizer + detokenizer + ledger")
    bench.add_argument("--requests", type=int, default=latency_bench.DEFAULT_REQUESTS)
    bench.add_argument("--seed", type=int, default=20261207)
    bench.add_argument("--json", action="store_true")
    bench.set_defaults(run=cmd_bench)

    snip = sub.add_parser("config-snippets", help="copy-paste settings that point a client at the gate")
    snip.add_argument("--target", default="all", choices=[*snippets.TARGETS, "all"])
    snip.add_argument("--port", type=int, default=8787)
    snip.set_defaults(run=cmd_config_snippets)

    wrap = sub.add_parser("mcp-wrap", help="firewall for a stdio MCP server: mcp-wrap [options] -- <command ...>")
    wrap.add_argument("--server-name", default="mcp")
    wrap.add_argument("--mode", default="REDACT_FORWARD", choices=MODES)
    wrap.add_argument("--policy", default=None)
    wrap.add_argument("--fail-open", action="store_true")
    wrap.add_argument("--allow-binary", action="append", default=[], help="allow one more launcher name (default: npx uvx python python3 node docker deno)")
    wrap.add_argument("command", nargs=argparse.REMAINDER)
    wrap.set_defaults(run=cmd_mcp_wrap)

    serve_mcp = sub.add_parser("mcp-serve", help="read-only MCP server on stdio (JSON-RPC 2.0, MCP 2026-07-28 and 2025-11-25; no port is opened)")
    serve_mcp.add_argument("--db", default=None, help="fleet.db for the veritas_chain_status tool (opened read-only)")
    serve_mcp.add_argument("--root", default=None, help="folder that veritas_verify_aegis_sig may read from (default: the current folder)")
    serve_mcp.set_defaults(run=cmd_mcp_serve)

    pilot = sub.add_parser("pilot-kit", help="sealed 7-day passive Shadow-AI pilot pack (A4 overview, IT quickstart, manifest) for one company")
    pilot.add_argument("--company", required=True, help="company name (HTML-escaped wherever it is written)")
    pilot.add_argument("--out-dir", required=True, help="folder for the three files (no '..', no secrets or repository folder)")
    pilot.add_argument("--json", action="store_true")
    pilot.set_defaults(run=cmd_pilot_kit)
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")  # tokens contain non-ASCII guillemets; the console code page must not decide the bytes
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    raise SystemExit(main())
