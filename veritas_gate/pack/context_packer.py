"""`veritas-gate pack`: a masked, token-budgeted Markdown pack of a folder, safe to paste into an AI tool (pure stdlib, nothing leaves the machine).

Never packed: .env*, secrets/, .git, *.pem / *.key / *.p12 / keystores, __pycache__, node_modules, binary files and files over 256 KB. What is
left is masked with the same detectors as the proxy. Budget tiers: (1) a compact tree, (2) the full text of small core files, (3) when the
budget narrows, only the `ast.parse` signature skeleton of the remaining .py files. The pack ends with a summary and the SHA-256 of
everything above it.

`--strict` verifies the finished pack against the sources with an independent scan; any raw secret or personal value left, or an explicitly
targeted forbidden path, makes the whole run refuse (exit 2) before a single byte is written.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from veritas_gate.engine.detectors import detect, fold_text
from veritas_gate.engine.tokenizer import SessionVault, tokenize_text
from veritas_gate.pack import ast_map

EXIT_OK, EXIT_ERROR, EXIT_REFUSED = 0, 1, 2
MAX_FILE_BYTES = 256 * 1024
MIN_TOKENS = 512
DEFAULT_TOKENS = 16000
FOOTER_RESERVE = 160  # tokens kept free for the summary and the seal line
FULL_SHARE_PCT = 60  # share of the free budget the full-text tier may use when everything cannot fit
TREE_SHARE_PCT = 30
SENSITIVE_DIRS = frozenset({".git", "secrets"})
NOISE_DIRS = frozenset({"__pycache__", "node_modules", ".venv", ".pytest_cache", ".ruff_cache"})
SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore")
SENSITIVE_NAMES = frozenset({"id_rsa", "id_ed25519", "id_ecdsa"})
CORE_NAMES = frozenset({"pyproject.toml", "package.json", "setup.py", "setup.cfg", "requirements.txt", "dockerfile", "makefile"})
ENTRY_NAMES = frozenset({"__main__.py", "main.py", "app.py", "__init__.py", "index.js", "index.ts"})
REDACTION_MODES = ("mask", "fpe")


class PackError(ValueError):
    """Bad request (not a privacy refusal); nothing was written."""


@dataclass(frozen=True)
class SourceFile:
    rel: str
    text: str


@dataclass(frozen=True)
class PackResult:
    code: int
    message: str
    text: str = ""
    map_html: str = ""
    summary: dict | None = None


def is_sensitive_name(name: str) -> bool:
    low = name.lower()
    return low.startswith(".env") or low.endswith(SENSITIVE_SUFFIXES) or low in SENSITIVE_NAMES or low in SENSITIVE_DIRS


def tokens_of(text: str) -> int:
    return (len(text.encode("utf-8")) + 3) // 4


def mask_text(text: str, vault: SessionVault) -> tuple[str, int]:
    """Masked text and how many values were replaced (the proxy's own detectors; source-code blocks are left readable)."""
    result = tokenize_text(text, vault)
    return result.text, sum(result.counts.values())


def collect(root: Path, exclude: frozenset[Path]) -> tuple[list[SourceFile], int]:
    """Readable text files below `root` (repo-relative, sorted) and how many entries were skipped by name, size or content kind.

    Excluded directories are counted and never entered or listed."""
    found: list[SourceFile] = []
    skipped = 0
    stack = [root]
    while stack:
        folder = stack.pop()
        with os.scandir(folder) as scan:
            entries = sorted(scan, key=lambda e: e.name)
        for entry in entries:
            low = entry.name.lower()
            if entry.is_symlink():
                skipped += 1
            elif entry.is_dir(follow_symlinks=False):
                if low in SENSITIVE_DIRS or low in NOISE_DIRS:
                    skipped += 1
                else:
                    stack.append(Path(entry.path))
            elif entry.is_file(follow_symlinks=False):
                if Path(entry.path).resolve() in exclude:
                    continue
                if is_sensitive_name(entry.name) or entry.stat().st_size > MAX_FILE_BYTES:
                    skipped += 1
                    continue
                data = Path(entry.path).read_bytes()
                try:
                    text = data.decode("utf-8") if b"\x00" not in data[:8192] else None
                except UnicodeDecodeError:
                    text = None
                if text is None:
                    skipped += 1
                    continue
                found.append(SourceFile(Path(entry.path).relative_to(root).as_posix(), text.replace("\r\n", "\n")))
    return sorted(found, key=lambda f: f.rel), skipped


def _fence(content: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", content)), default=0)
    return "`" * max(3, longest + 1)


def _section(rel: str, kind: str, content: str) -> str:
    fence, body = _fence(content), content.rstrip("\n")
    return f"### {rel} [{kind}]\n\n{fence}\n{body}\n{fence}\n\n"


def _rank(rel: str) -> int:
    name = rel.rsplit("/", 1)[-1].lower()
    if "/" not in rel and (name.startswith("readme") or name in CORE_NAMES):
        return 0
    return 1 if name in ENTRY_NAMES else 2


def residual_findings(sources: list[SourceFile], body: str, mode: str) -> int:
    """Raw detected values from the SOURCES that still appear in the finished pack (+ any detection left in a mask-mode pack)."""
    folded, left = fold_text(body), 0
    for source in sources:
        left += sum(1 for item in detect(source.text) if item.value in folded)
    if mode == "mask":
        left += len(detect(body))
    return left


def _forbidden_target(target: Path) -> bool:
    return any(is_sensitive_name(part) for part in target.parts if part not in (target.anchor, ""))


def pack(target: Path, *, max_tokens: int = DEFAULT_TOKENS, mode: str = "mask", strict: bool = False, exclude: tuple[Path, ...] = (),
         want_map: bool = False) -> PackResult:
    if mode not in REDACTION_MODES:
        raise PackError(f"redaction mode must be one of: {', '.join(REDACTION_MODES)}")
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or max_tokens < MIN_TOKENS:
        raise PackError(f"--max-tokens must be a whole number of at least {MIN_TOKENS}")
    target = Path(target)
    if not target.exists():
        raise PackError("target does not exist")
    explicit = _forbidden_target(target.resolve())
    if explicit and strict:
        return PackResult(EXIT_REFUSED, "pack refused (strict): the target is a forbidden path (secrets, key, env or git data); nothing was written")
    root = target.resolve() if target.is_dir() else target.resolve().parent
    blocked = frozenset(p.resolve() for p in exclude)
    sources: list[SourceFile] = []
    skipped = 0
    if explicit:
        skipped = 1  # a forbidden path was targeted on purpose: nothing below it is read (strict mode refused above)
    elif target.is_dir():
        sources, skipped = collect(root, blocked)
    else:
        try:
            if target.stat().st_size > MAX_FILE_BYTES:
                raise UnicodeDecodeError("utf-8", b"", 0, 1, "too large")
            sources = [SourceFile(target.name, target.read_text(encoding="utf-8").replace("\r\n", "\n"))]
        except UnicodeDecodeError:
            skipped = 1
    vault = SessionVault("token" if mode == "mask" else "fpe")
    full = {s.rel: mask_text(s.text, vault) for s in sources}
    skel_src = {s.rel: ast_map.skeleton(s.text) for s in sources if s.rel.endswith(".py")}
    skel = {rel: mask_text(text, vault) for rel, text in skel_src.items() if text is not None}
    header = f"# VERITAS-GATE safe context pack\n\nTarget: `{root.name}` · redaction: {mode} · budget: {max_tokens} approx. tokens\n\n"
    full_cost = {rel: tokens_of(_section(rel, "full", masked)) for rel, (masked, _n) in full.items()}
    tree_estimate = tokens_of("\n".join(f"{rel}  [skeleton]" for rel in full)) + 12
    tree_cap = max_tokens * TREE_SHARE_PCT // 100
    avail = max_tokens - FOOTER_RESERVE - tokens_of(header) - min(tree_estimate, tree_cap) - tokens_of("## Tree\n\n```text\n```\n\n## Files\n\n")
    order = sorted(full, key=lambda rel: (_rank(rel), len(full[rel][0]), rel))
    chosen_full: set[str] = set()
    if sum(full_cost.values()) <= avail:
        chosen_full = set(full)
    else:
        used, cap = 0, avail * FULL_SHARE_PCT // 100
        for rel in order:
            if used + full_cost[rel] <= cap:
                chosen_full.add(rel)
                used += full_cost[rel]
    used = sum(full_cost[rel] for rel in chosen_full)
    chosen_skel: set[str] = set()
    for rel in order:
        if rel in chosen_full or rel not in skel:
            continue
        cost = tokens_of(_section(rel, "skeleton", skel[rel][0]))
        if used + cost <= avail:
            chosen_skel.add(rel)
            used += cost
    status = {rel: "full" if rel in chosen_full else "skeleton" if rel in chosen_skel else "omitted" for rel in full}
    lines, shown = [], 0
    for rel in sorted(full):
        line = f"{rel}  [{status[rel]}]"
        if shown + tokens_of(line + "\n") > tree_cap:
            lines.append(f"... +{len(full) - len(lines)} more files")
            break
        lines.append(line)
        shown += tokens_of(line + "\n")
    parts = [header, "## Tree\n\n```text\n", "\n".join(lines), "\n```\n\n## Files\n\n"]
    redactions = 0
    for rel in sorted(full):
        if status[rel] == "full":
            parts.append(_section(rel, "full", full[rel][0]))
            redactions += full[rel][1]
        elif status[rel] == "skeleton":
            parts.append(_section(rel, "skeleton", skel[rel][0]))
            redactions += skel[rel][1]
    body = "".join(parts)
    emitted = [s for s in sources if status[s.rel] != "omitted"]
    residual = residual_findings(emitted, body, mode)
    if strict and residual:
        return PackResult(EXIT_REFUSED, f"pack refused (strict): {residual} sensitive value(s) would remain in the pack; nothing was written")
    summary = {"files_full": len(chosen_full), "files_skeleton": len(chosen_skel), "files_omitted": len(full) - len(chosen_full) - len(chosen_skel),
               "skipped_sensitive": skipped, "redactions_applied": redactions, "residual_unmasked": residual, "approx_tokens": tokens_of(body),
               "max_tokens": max_tokens, "redaction_mode": mode}
    text = body + "## Pack summary\n\n```json\n" + json.dumps(summary, indent=2, sort_keys=True) + "\n```\n\n"
    text += f"SHA-256 (everything above): {hashlib.sha256(text.encode('utf-8')).hexdigest()}\n"
    if tokens_of(text) > max_tokens:
        raise PackError("the budget is too small for this folder's tree; raise --max-tokens")
    page = ""
    if want_map:
        py = {s.rel: s.text for s in sources if s.rel.endswith(".py")}
        edges, info = ast_map.build_edges(py)
        page = ast_map.render_html(edges, info, root.name)[0]
    return PackResult(EXIT_OK, "ok", text, page, summary)


def _write_atomic(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    scratch = path.with_name(path.name + ".tmp")
    scratch.write_text(text, encoding="utf-8", newline="\n")
    os.replace(scratch, path)


def run(target: str, out: str, map_out: str | None, max_tokens: int, mode: str, strict: bool) -> tuple[int, dict | str]:
    """CLI core: (exit code, summary dict on success or a refusal message). Files are written only after every check passed."""
    outputs = tuple(Path(p) for p in (out, map_out) if p)
    result = pack(Path(target), max_tokens=max_tokens, mode=mode, strict=strict, exclude=outputs, want_map=bool(map_out))
    if result.code != EXIT_OK:
        return result.code, result.message
    _write_atomic(Path(out), result.text)
    if map_out:
        _write_atomic(Path(map_out), result.map_html)
    return EXIT_OK, result.summary or {}
