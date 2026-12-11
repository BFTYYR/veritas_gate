# VERITAS-GATE — Project Constitution (single source of truth)

- **Mission:** local, zero-leak privacy layer for LLM use on Windows: privacy proxy, clipboard airlock, tamper-evident ledger, cockpit.
- **Zero deps at runtime:** Python 3.12 standard library only. No Node, no bundlers, no external CDN. Dev: pytest, ruff, Playwright.
- **Loopback only:** the proxy binds `127.0.0.1`, never `0.0.0.0`. Upstreams are allow-listed and SSRF-checked (no private/metadata IPs). The opt-in fleet collector may bind elsewhere and offers native TLS (`--tls-cert/--tls-key`).
- **No raw secrets at rest:** the vault lives in RAM; the ledger stores counts + hashes only; logs never print values.
- **DOM safety:** `0 innerHTML`, `0 eval`, `0 new Function`, no inline script or handler, `0` external requests from the cockpit.
- **Code honesty:** no stubs, no hollow functions, no `except: pass`, no blanket `except Exception`; narrow the exception.
- **Tests:** `python -m pytest` must pass 100% with 0 skips before every commit. Never weaken or delete a test to pass.
- **Lint:** `ruff check .` clean; fix the cause, do not add `# noqa`.
- **Secrets:** never read, print or commit `.env*`, `secrets/`, `*.pem`, `*.key`, `*.db*`.
- **Git:** explicit `git add <file>`; one atomic commit per change; no `--no-verify`, no force-push.
- **Layout:** `engine/` (detect + tokenize), `proxy/` (HTTP + SSE), `airlock/` (clipboard), `audit/` (ledger), `web/` (cockpit), `__main__.py` (CLI).
- **Delivery:** every task ends with Status / Files Changed / Verification Evidence / Tool Invocations & Retries.
