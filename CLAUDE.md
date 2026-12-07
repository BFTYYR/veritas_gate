# VERITAS-GATE — Claude Code adapter

Shared contract: @AGENTS.md

- Run tests with `python -m pytest` (full suite is fast, about 20 s, hermetic: mock upstream on 127.0.0.1, in-memory clipboard).
- Lint with `python -m ruff check .`; fix causes, never add `# noqa` or loosen `pyproject.toml`.
- Run the external gate from AI_COMPANY (read-only): `python -B -m tools.agent_gate verify --repo C:/Users/behlu/veritas_gate --quick`.
- Do not touch `C:\Users\behlu\AI_COMPANY`, any `.env*`, `secrets/` or `*.db*` from here.
- UI work: check 390x844 and 1440x900 in a real browser (`tests/test_cockpit_playwright.py` writes proofs to `artifacts/veritas_ui_proof/`).
