"""Static assets of the local cockpit, served by the proxy itself on the same loopback port (no CDN, no inline script)."""
from __future__ import annotations

from importlib import resources
from pathlib import Path

WEB_DIR = Path(__file__).resolve().parent
CSP = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
_ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/styles.css": ("styles.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}


def asset(path: str) -> tuple[str, bytes] | None:
    """(content type, bytes) for a cockpit asset path, or None when the path is not one."""
    entry = _ASSETS.get(path)
    if entry is None:
        return None
    try:
        data = resources.files("veritas_gate.web").joinpath(entry[0]).read_bytes()
    except (FileNotFoundError, OSError, ModuleNotFoundError):
        data = (WEB_DIR / entry[0]).read_bytes()
    return entry[1], data
