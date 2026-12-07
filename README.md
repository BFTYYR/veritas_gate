# VERITAS-GATE

Local DLP and firewall for LLM and MCP traffic on Windows. Nothing sensitive leaves the machine: prompts and tool
calls are tokenized before they go upstream, answers are restored on the way back, MCP tool output is screened for
prompt injection, and every decision is written to a tamper-evident ledger that holds counts only.

Python 3.12, standard library only at runtime. No telemetry, no CDN, no remote code.

## What it does

| Module | Path | Job |
|---|---|---|
| Engine | `veritas_gate/engine` | TR phones (7 formats), IBAN (mod-97), TCKN (mod-11), cards (Luhn), e-mail, API keys (`sk-`, `ghp_`, `AIza`, `AKIA`, Bearer, PEM), JWT, plus company terms. Dates, versions, amounts and plain numbers are never touched. Reversible tokens `«VG:IBAN:01»` or format-preserving synthetic values. JSON hidden inside strings (OpenAI `tool_calls[].function.arguments`) is tokenized structurally and stays valid JSON. |
| Proxy | `veritas_gate/proxy` | `127.0.0.1:8787`. OpenAI chat/responses and Anthropic messages, including `tool_calls`, `tool_use` and `tool_result`; JSON and live SSE with chunk-safe restore. SSRF guard. Measured p50/p95 inline latency. `fail_closed` (default): a screening or ledger failure returns HTTP 503 and nothing leaves. |
| MCP guard | `veritas_gate/mcp_guard` | `mcp-wrap` puts any stdio MCP server behind the gate (NDJSON and `Content-Length` framing, batches). Arguments are tokenized or blocked with `-32001 VERITAS_POLICY_BLOCKED` (the server gets 0 bytes); results are scanned for indirect prompt injection and leaked secrets. |
| Policy | `veritas_gate/policy` | `veritas_policy.json`: exact secret terms (case-insensitive), custom regexes (ReDoS-screened), per-agent modes through the `X-Veritas-Agent` header. |
| Airlock | `veritas_gate/airlock` | Masks sensitive clipboard text, keeps it out of Windows clipboard history, restores tokens when an answer is copied back. |
| Ledger | `veritas_gate/audit` | SQLite WAL, SHA-256 hash chain. Any edit or deletion in the middle is `TAMPER_DETECTED`. Raw values are never stored. `compliance_report` renders the KVKK / GDPR / ISO-42001 evidence report. |
| Cockpit | `veritas_gate/web` | Dark page at `http://127.0.0.1:8787/`: live health, p50/p95, MCP and injection counters, mode switch, mask/restore lab, chain verification, one-click audit report, "30 saniyede bağla" panel. |

## Modes

- `REDACT_FORWARD` (default): tokenize, forward, restore the answer.
- `AUDIT_ONLY`: forward unchanged, record counts only.
- `BLOCK_ON_LEAK`: a high-risk value (key, JWT, PEM, card, IBAN, TCKN, company term) returns HTTP 403 and nothing is sent upstream.

## Connect in 30 seconds

```powershell
python -m veritas_gate serve --policy veritas_policy.json
python -m veritas_gate config-snippets --target all
```

`config-snippets` prints ready-to-paste settings, for example `ANTHROPIC_BASE_URL=http://127.0.0.1:8787`,
`OPENAI_BASE_URL=http://127.0.0.1:8787/v1` and an `mcp.json` that wraps a server:

```powershell
python -m veritas_gate mcp-wrap --server-name files --mode BLOCK_ON_LEAK -- npx -y @modelcontextprotocol/server-filesystem .
```

Keep your own provider key in the client; it is passed through to the provider unchanged. Set `--token` (or
`VERITAS_GATE_TOKEN`) to require `X-VeritasGate-Token`; open the cockpit with `#token=...`.

Double-click `launch_veritas_gate.pyw` (or run it with `pythonw`) to start the gate without a console window.
A second start only opens the cockpit of the running instance.

## Policy file

```json
{
  "exact_terms": ["Operation Falcon"],
  "custom_patterns": [{"name": "ticket", "pattern": "VG-\\d{5}"}],
  "agents": {"support-bot": "BLOCK_ON_LEAK", "dev-agent": "REDACT_FORWARD"}
}
```

Patterns with nested or alternated repeats, back-references, empty matches or more than 12 quantifiers are rejected at load.

## Evidence

```powershell
python -m veritas_gate verify-chain
python -m veritas_gate export-report --format html --out report.html
python -m veritas_gate export-report --format json --out report.json
```

The report holds periods, counts per category, p50/p95, the chain verdict (`VERIFIED` or `TAMPER_DETECTED`), the head
hash and a KVKK / GDPR / ISO-42001 mapping table. The mapping is informational, not legal advice.

## Limits worth knowing

- Removal of the newest ledger rows cannot be seen from the chain alone. Keep `head_hash` elsewhere and pass it back with `--anchor`.
- Detection is pattern plus checksum based. A secret in a shape no detector or policy rule knows is not caught.
- Streamed tool-call arguments are restored token by token; a restored value that contains quotes or line breaks (a PEM block) is only guaranteed valid JSON in non-streaming responses.
- Injection detection is a pattern list: it catches the common phrasings, not every possible attack.
- The upstream provider still sees the structure of your text; only the sensitive values are replaced.

## Develop

```powershell
python -m pip install -e .[dev]
python -m pytest -q
ruff check .
```
