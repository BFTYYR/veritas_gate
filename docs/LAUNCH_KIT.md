# VERITAS-GATE v3.9.2 — Launch Kit

Copyright (c) 2026 BFTYYR · License: [BFTYYR Source-Available License v1.0](../LICENSE) · Contact: `behlulfaruk0@gmail.com`

All metrics below are directly measured from this repository on Windows 10 / Python 3.12 (no invented benchmarks).

## 1. Verified Facts & Measurements

- **Runtime dependencies:** `dependencies = []` (pure Python 3.12 standard library, `127.0.0.1` loopback only, zero telemetry)
- **Automated tests:** `815` passed (`0` failed, `0` skipped), including `tests/test_adversarial_stress.py`
- **Measured latency (`dist/site/index.html`, 500-request deterministic run):** `0.895 ms` median per request (`1054.6 req/s`) vs v3.0 baseline `7.17 ms` (`134.6 req/s`)
- **Adversarial stress latency (Phase 5):** 100 KB worst-case ReDoS trap (`card_repeat`, after surgical fix from `440.01 ms`) = **`178.53 ms`**; 1 MB malformed/nested JSON double scan = **`1421.1 ms`**
- **Security audit:** `appsec_redteam scan-frontend-f12` `100/100 PASS` (`0` CRITICAL, `0` HIGH) on `dist/site/`
- **OCSF schema:** `1.9.0` (`class_uid: 2004`, SHA-256 hash-chained local audit ledger)

## 2. GitHub Release Notes Draft (`v3.9.2`)

### English
VERITAS-GATE v3.9.2 is a local, zero-dependency LLM privacy proxy, clipboard airlock, and SHA-256 hash-chained audit ledger built solely with the Python 3.12 standard library.

- Detects and tokenizes TR/EN PII and secrets (IBAN mod-97, TCKN mod-11, Luhn cards, phones, emails, API keys, JWTs, PEM blocks, plus optional enterprise detectors) before prompts leave the machine, and restores tokens locally on return.
- Includes MCP tool-poisoning / rug-pull defense, Office file airlock (`.docx`, `.xlsx`), OCSF `1.9.0` audit export, CEF/ECS SIEM export, and `aegis.lock/1` + detached ES256 signature verification.
- Adds offline ECDSA P-256 commercial license verification (`VG1.`), `tools/release_preflight.py`, runnable `examples/demo_scan.py`, offline CI templates, and deterministic fuzz/ReDoS stress coverage (`card_repeat` 100 KB reduced from `440.01 ms` to `178.53 ms`).
- License: BFTYYR Source-Available License v1.0 (`Pilot` `$0` 14-day evaluation / `Team` `$499/mo` / `Enterprise` `$2,500/mo`). Request offline keys via `behlulfaruk0@gmail.com`.

### Türkçe
VERITAS-GATE v3.9.2; saf Python 3.12 standart kütüphanesiyle yazılmış, sıfır bağımlılıklı yerel LLM gizlilik geçidi, pano hava kilidi ve SHA-256 zincirli denetim defteridir.

- IBAN (mod-97), TCKN (mod-11), kart (Luhn), telefon, e-posta, API anahtarları, JWT ve PEM bloklarını modele gitmeden önce yerelde jetona çevirir; yanıtı yalnız cihazda geri çözer.
- MCP tool-poisoning / rug-pull koruması, Ofis (`.docx`, `.xlsx`) hava kilidi, OCSF `1.9.0` ve CEF/ECS SIEM çıktısı, `aegis.lock/1` doğrulaması ve çevrimdışı `VG1.` P-256 lisanslama içerir.
- `examples/demo_scan.py`, çevrimdışı CI şablonları, `tools/release_preflight.py` ve deterministik fuzz/ReDoS stres testleri eklendi (`card_repeat` 100 KB: `440.01 ms` -> `178.53 ms`).
- Lisans: BFTYYR Source-Available License v1.0 (`Pilot` `$0` / `Team` `$499/ay` / `Enterprise` `$2.500/ay`). Çevrimdışı anahtar talebi: `behlulfaruk0@gmail.com`.

## 3. Technical Launch Post Drafts

### Show HN
**Title:** Show HN: VERITAS-GATE – Zero-dependency local LLM privacy proxy (Python 3.12 stdlib)

I built VERITAS-GATE to redact secrets and regulated identifiers (API keys, JWTs, PEM blocks, IBAN mod-97, TCKN mod-11, Luhn cards, phones, emails) on `127.0.0.1` before they reach an LLM endpoint, then restore them locally when the reply returns.

Architecture highlights:
- `dependencies = []` (pure Python 3.12 stdlib, zero telemetry, no external CDN in the web cockpit or showcase site).
- Measured locally on 500 deterministic TR/EN requests: `0.895 ms` median per request (`1054.6 req/s`), SHA-256 hash-chained SQLite audit ledger, OCSF `1.9.0` events.
- Includes MCP tool-poisoning & rug-pull SHA-256 pinning, Office `.docx`/`.xlsx` airlock, and an adversarial stress test suite (`815` total tests passing; 100 KB regex-trap worst-case `178.53 ms` after optimizing card windowing).
- 60-second check: `python -B examples/demo_scan.py`.

Source-available under BFTYYR Source-Available License v1.0 (free 14-day Pilot evaluation; commercial offline `VG1.` keys via `behlulfaruk0@gmail.com`).

### Reddit (`r/netsec` / `r/Python`)
**Title:** VERITAS-GATE v3.9.2: pure-stdlib Python 3.12 loopback DLP proxy & MCP guard for LLM traffic

Built a local-only privacy proxy (`127.0.0.1`, `dependencies = []`) that checksum-validates PII/secrets before tokenizing outbound prompts and logs counts-only entries in a SHA-256 hash-chained ledger (OCSF `1.9.0`).

What we measured and tested:
- 500-request deterministic benchmark: `0.895 ms` p50 (`1054.6 req/s`).
- `815` passing tests (`0` fail, `0` skip), including 1 MB malformed/nested JSON fuzzing (`1421.1 ms` double scan) and 100 KB ReDoS traps (`178.53 ms` worst-case after pre-compiling group regexes and adding digit-length prefix skips in `detectors.py`).
- Offline ECDSA P-256 (`VG1.`) licensing — zero phone-home. Try `python -B examples/demo_scan.py`.

## 4. Direct License Inquiry Workflow

1. Buyer sends tier (`Team` `$499/mo` or `Enterprise` `$2,500/mo`), seat count, and organization name to `behlulfaruk0@gmail.com`.
2. Vendor generates/signs an offline `VG1.` token outside any git repo via `veritas_gate.tools.fulfill_order issue`.
3. Buyer verifies locally (`python -B -m veritas_gate license status`); zero network access required.
