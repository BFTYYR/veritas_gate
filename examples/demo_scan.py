"""Runnable 60-second offline proof demo for VERITAS-GATE (pure Python 3.12 stdlib).

Run from repo root:
    python -B examples/demo_scan.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from veritas_gate.engine.tokenizer import SessionVault, detokenize_text, tokenize_text  # noqa: E402


def main() -> int:
    synth_key = "sk-" + "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f"
    iban = "TR330006100519786457841326"
    tckn = "10000000146"
    email = "ayse.yilmaz@sirket-ornek.com"
    sample = (
        f"Müşteri: {email}, TCKN: {tckn}, IBAN: {iban}, "
        f"API anahtarı: {synth_key}. Tutar: 12.500 TL, tarih: 19.12.2026."
    )

    vault = SessionVault(mode="token")
    result = tokenize_text(sample, vault)
    restored = detokenize_text(result.text, vault)

    leaked = [val for val in (iban, tckn, email, synth_key) if val in result.text]
    assert not leaked, f"raw secrets leaked: {len(leaked)}"
    assert restored == sample, "round-trip mismatch"
    assert "12.500 TL" in result.text and "19.12.2026" in result.text

    summary = {
        "status": "PASS",
        "counts": result.counts,
        "high_risk": result.high_risk,
        "round_trip_exact": restored == sample,
        "masked_preview": result.text,
    }
    sys.stdout.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
