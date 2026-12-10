"""Deterministic offline benchmark: tokenize + detokenize + ledger append on realistic TR/EN texts with PII and secrets.

No network and no external service: the texts come from a seeded generator, the ledger is a throw-away SQLite file in a
temporary directory. The same seed always produces the same texts, so two runs differ only by machine speed.
"""
from __future__ import annotations

import json
import platform
import random
import tempfile
import time
from pathlib import Path

from veritas_gate import __version__
from veritas_gate.audit.compliance_report import percentile
from veritas_gate.audit.ledger import Ledger
from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, tokenize_text

DEFAULT_REQUESTS = 500
_ALNUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
_NAMES = ("ayse.yilmaz", "mehmet.kaya", "john.smith", "emma.jones", "can.ozturk", "sara.lee")
_DOMAINS = ("sirket-ornek.com", "example-corp.com", "firma.com.tr")
TEMPLATES = (
    "Merhaba, IBAN'ım {iban}, TCKN {tckn}, kartım {card}, telefonum {phone}. Toplantı 07.12.2026, tutar 12.500 TL.",
    "Please wire the invoice to {iban} and email {email}. Card on file {card}, call {phone} if it fails. Version 1.1.2.",
    "Müşteri {email} için API anahtarı {key} tanımlandı; TCKN {tckn} doğrulandı, telefon {phone}.",
    "Customer note: key={key} must never be shared. Contact {email}, phone {phone}, IBAN {iban}.",
    "Sevkiyat 14.12.2026 tarihinde, ödeme kartı {card}, iletişim {email}, kimlik {tckn}. Sipariş toplamı 3.450,75 TL.",
    "Deploy log: token {key} rotated at 10:42, owner {email}, escalation {phone}. Build 4821 passed in 12.5 s.",
)


def _iban(rng: random.Random) -> str:
    bban = "00061" + "0" + "".join(rng.choice("0123456789") for _ in range(16))
    numeric = int("".join(str(int(c, 36)) for c in bban + "TR00"))
    return f"TR{98 - numeric % 97:02d}{bban}"


def _tckn(rng: random.Random) -> str:
    digits = [rng.randint(1, 9)] + [rng.randint(0, 9) for _ in range(8)]
    digits.append(((sum(digits[0:9:2]) * 7) - sum(digits[1:8:2])) % 10)
    digits.append(sum(digits) % 10)
    return "".join(map(str, digits))


def _card(rng: random.Random) -> str:
    body = [4] + [rng.randint(0, 9) for _ in range(14)]
    total = sum(d * 2 - 9 if d * 2 > 9 else d * 2 for d in body[::-1][0::2]) + sum(body[::-1][1::2])
    digits = "".join(map(str, body)) + str((10 - total % 10) % 10)
    return " ".join(digits[i:i + 4] for i in range(0, 16, 4))


def _phone(rng: random.Random) -> str:
    return f"+90 5{rng.randint(30, 59)} {rng.randint(100, 999)} {rng.randint(10, 99)} {rng.randint(10, 99)}"


def _email(rng: random.Random) -> str:
    return f"{rng.choice(_NAMES)}{rng.randint(1, 99)}@{rng.choice(_DOMAINS)}"


def _key(rng: random.Random) -> str:
    return "sk" + "-proj-" + "".join(rng.choice(_ALNUM) for _ in range(40))


def make_texts(count: int, seed: int) -> list[str]:
    rng = random.Random(seed)
    texts = []
    for _ in range(count):
        values = {"iban": _iban(rng), "tckn": _tckn(rng), "card": _card(rng), "phone": _phone(rng), "email": _email(rng), "key": _key(rng)}
        texts.append(rng.choice(TEMPLATES).format(**values))
    return texts


def _stats(samples_ns: list[int]) -> dict:
    ms = [n / 1_000_000 for n in samples_ns]
    return {"p50": percentile(ms, 50), "p95": percentile(ms, 95), "p99": percentile(ms, 99), "max": round(max(ms), 3) if ms else None}


def run_benchmark(requests: int = DEFAULT_REQUESTS, seed: int = 20261207) -> dict:
    if not 1 <= requests <= 100_000:
        raise ValueError("requests must be between 1 and 100000")
    texts = make_texts(requests, seed)
    tokenize_ns: list[int] = []
    restore_ns: list[int] = []
    ledger_ns: list[int] = []
    total_ns: list[int] = []
    entities = 0
    mismatches = 0
    with tempfile.TemporaryDirectory(prefix="veritas_bench_") as scratch:
        with Ledger(Path(scratch) / "bench.db") as ledger:
            wall_start = time.perf_counter_ns()
            for text in texts:
                vault = SessionVault("token")
                t0 = time.perf_counter_ns()
                result = tokenize_text(text, vault, enterprise_kinds=True)  # the proxy's real path, with the four v3.4 detectors on
                t1 = time.perf_counter_ns()
                restored = detokenize_text(result.text, vault)
                t2 = time.perf_counter_ns()
                ledger.append(session_id=vault.session_id, provider="openai", mode="REDACT_FORWARD", counts=result.counts, action="REDACTED")
                t3 = time.perf_counter_ns()
                tokenize_ns.append(t1 - t0)
                restore_ns.append(t2 - t1)
                ledger_ns.append(t3 - t2)
                total_ns.append(t3 - t0)
                entities += sum(result.counts.values())
                mismatches += restored != text
            wall_ns = time.perf_counter_ns() - wall_start
            chain_ok = ledger.verify_chain().ok
    return {
        "tool": f"veritas-gate {__version__}",
        "requests": requests,
        "seed": seed,
        "entities_masked": entities,
        "round_trip_mismatches": mismatches,
        "ledger_chain_ok": chain_ok,
        "latency_ms": {"tokenize": _stats(tokenize_ns), "detokenize": _stats(restore_ns), "ledger_append": _stats(ledger_ns), "total_per_request": _stats(total_ns)},
        "throughput_req_per_s": round(requests / (wall_ns / 1_000_000_000), 1),
        "environment": {"python": platform.python_version(), "system": platform.system(), "network_used": False},
    }


def render_text(report: dict) -> str:
    lines = [f"{report['tool']} benchmark: {report['requests']} requests, {report['entities_masked']} entities masked, "
             f"{report['throughput_req_per_s']} req/s, round-trip mismatches {report['round_trip_mismatches']}, ledger chain ok {report['ledger_chain_ok']}"]
    for stage, stat in report["latency_ms"].items():
        lines.append(f"  {stage:<18} p50 {stat['p50']} ms  p95 {stat['p95']} ms  p99 {stat['p99']} ms  max {stat['max']} ms")
    return "\n".join(lines) + "\n"


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2) + "\n"
