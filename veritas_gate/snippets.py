"""Copy-paste connection snippets: point a client at the local gate in about 30 seconds."""
from __future__ import annotations

TARGETS = ("claude-code", "cursor", "python", "mcp")
LABELS = {"claude-code": "Claude Code", "cursor": "Cursor", "python": "Python", "mcp": "MCP"}


def render(target: str, *, host: str = "127.0.0.1", port: int = 8787) -> str:
    base = f"http://{host}:{port}"
    if target == "claude-code":
        return (
            "# .env / bash\n"
            f"ANTHROPIC_BASE_URL={base}\n\n"
            "# PowerShell (bu oturum)\n"
            f'$env:ANTHROPIC_BASE_URL = "{base}"\n\n'
            "# PowerShell (kalıcı)\n"
            f'[Environment]::SetEnvironmentVariable("ANTHROPIC_BASE_URL", "{base}", "User")\n'
        )
    if target == "cursor":
        return (
            "# Cursor > Settings > Models > Override OpenAI Base URL\n"
            f"{base}/v1\n\n"
            "# ya da ortam değişkeni\n"
            f"OPENAI_BASE_URL={base}/v1\n"
            f'$env:OPENAI_BASE_URL = "{base}/v1"\n'
        )
    if target == "python":
        return (
            "from openai import OpenAI\n"
            f'client = OpenAI(base_url="{base}/v1", default_headers={{"X-Veritas-Agent": "dev-agent"}})\n\n'
            "import anthropic\n"
            f'claude = anthropic.Anthropic(base_url="{base}", default_headers={{"X-Veritas-Agent": "dev-agent"}})\n'
        )
    if target == "mcp":
        return (
            "{\n"
            '  "mcpServers": {\n'
            '    "files": {\n'
            '      "command": "python",\n'
            '      "args": ["-m", "veritas_gate", "mcp-wrap", "--server-name", "files", "--mode", "REDACT_FORWARD", "--",\n'
            '               "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]\n'
            "    }\n"
            "  }\n"
            "}\n"
        )
    raise ValueError(f"unknown target {target!r}; choose from {TARGETS} or 'all'")


def render_all(*, host: str = "127.0.0.1", port: int = 8787) -> dict[str, str]:
    return {target: render(target, host=host, port=port) for target in TARGETS}
