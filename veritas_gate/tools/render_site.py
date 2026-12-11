"""Render the sales site with the founder's real contact e-mail, without ever inventing one.

    python -B -m veritas_gate.tools.render_site --out-dir D:\\site_out [--contact-email you@yourcompany.com]

`site/index.html` and `site/styles.css` are copied to --out-dir; with --contact-email the `<!-- contact-slot -->` marker becomes a mailto call-to-action.
Without it the copy is byte-identical to the source and no address appears. The source files are never modified.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = ROOT / "site"
MARKER = "<!-- contact-slot -->"
_EMAIL = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
FILES = ("index.html", "styles.css")


class SiteError(ValueError):
    pass


def render(page: str, email: str | None) -> str:
    if email is None:
        return page
    if len(email) > 254 or not _EMAIL.match(email) or ".." in email:
        raise SiteError("--contact-email is not a plain e-mail address")
    if page.count(MARKER) != 1:
        raise SiteError("the contact slot marker is missing from site/index.html")
    shown = html.escape(email, quote=True)
    link = f'<p class="actions"><a class="cta btn-primary" href="mailto:{shown}">{shown} adresine yazın</a></p>'
    return page.replace(MARKER, link)


def build(out_dir: Path, email: str | None, source: Path = SITE) -> list[str]:
    page = (source / "index.html").read_bytes().decode("utf-8")
    newline = "\r\n" if "\r\n" in page else "\n"
    rendered = render(page.replace("\r\n", "\n"), email).replace("\n", newline)
    if out_dir.resolve() == source.resolve():
        raise SiteError("--out-dir must not be the source site folder")
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "index.html").write_bytes(rendered.encode("utf-8"))
    (out_dir / "styles.css").write_bytes((source / "styles.css").read_bytes())
    return list(FILES)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="render_site", description="copy the sales site, optionally with a real contact e-mail")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--contact-email", default=None)
    args = parser.parse_args(argv)
    try:
        written = build(Path(args.out_dir), args.contact_email)
    except (SiteError, OSError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"out_dir": args.out_dir, "files": written, "contact": bool(args.contact_email)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
