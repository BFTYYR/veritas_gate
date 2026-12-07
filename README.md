# VERITAS-GATE

Local, zero-leak privacy gateway for LLM use on Windows. Nothing sensitive leaves the machine: prompts are
tokenized before they go upstream, answers are restored on the way back, and every decision is written to a
tamper-evident ledger that holds counts only.

Python 3.12, standard library only at runtime. No telemetry, no CDN, no remote code.

## What it does

| Module | Path | Job |
|---|---|---|
| Engine | `veritas_gate/engine` | Detects TR phones (7 formats), IBAN (mod-97), TCKN (mod-11), cards (Luhn), e-mail, API keys (`sk-`, `ghp_`, `AIza`, `AKIA`, Bearer, PEM), JWT. Dates, versions, amounts and plain numbers are never touched. Reversible tokens `«VG:IBAN:01»` or format-preserving synthetic values. |
| Proxy | `veritas_gate/proxy` | `127.0.0.1:8787`. OpenAI chat/responses and Anthropic messages, JSON and live SSE with chunk-safe restore. SSRF guard (allow-list, IP pinning). |
| Airlock | `veritas_gate/airlock` | Masks sensitive clipboard text, keeps it out of Windows clipboard history, restores tokens when an answer is copied back. |
| Ledger | `veritas_gate/audit` | SQLite WAL, SHA-256 hash chain. Any edit or deletion in the middle is `TAMPER_DETECTED`. Raw values are never stored. |
| Cockpit | `veritas_gate/web` | Dark single page at `http://127.0.0.1:8787/`: live health badge, mode switch, mask/restore lab, chain verification. |

## Modes

- `REDACT_FORWARD` (default): tokenize, forward, restore the answer (JSON and streaming).
- `AUDIT_ONLY`: forward unchanged, record counts only.
- `BLOCK_ON_LEAK`: a high-risk value (key, JWT, PEM, card, IBAN, TCKN) returns HTTP 403 and nothing is sent upstream.

## Use

```powershell
python -m veritas_gate doctor
python -m veritas_gate serve --mode REDACT_FORWARD
python -m veritas_gate sanitize --text "IBAN TR330006100519786457841326"
python -m veritas_gate clipboard watch
python -m veritas_gate verify-chain
python -m veritas_gate export-report --out report.json
```

Point a client at the proxy by changing its base URL to `http://127.0.0.1:8787` (for example the OpenAI SDK
`base_url`), and keep your own provider key in the client; it is passed through to the provider unchanged.
Set `--token` (or `VERITAS_GATE_TOKEN`) to require `X-VeritasGate-Token`; open the cockpit with `#token=...`.

## Limits worth knowing

- Tail deletion of the newest ledger rows cannot be seen from the chain alone. Keep `head_hash` from
  `verify-chain` somewhere else and pass it back with `--anchor`.
- Detection is pattern plus checksum based. A secret in a free-form shape no detector knows is not caught.
- The upstream provider still sees the structure of your text; only the sensitive values are replaced.

## Develop

```powershell
python -m pip install -e .[dev]
python -m pytest -q
ruff check .
```
