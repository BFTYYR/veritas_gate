"""0-LLM structure tools for `pack`: signature skeletons and a module import / call evidence map built only from `ast.parse`.

`ast.parse` never executes the code it reads. Every edge in the map is a real import statement or a real call expression found at a
`file:line`; nothing is guessed. The HTML page is one static file: no script, no CDN, no inline style attribute, a CSP that allows only its
own `<style>` block.
"""
from __future__ import annotations

import ast
import hashlib
import html
import json
from dataclasses import dataclass

from veritas_gate import __version__

MAX_DOC_CHARS = 240
MAX_EDGE_ROWS = 2000
CSS = """
:root { color-scheme: light; --bg: #eef0f3; --paper: #fff; --text: #14181f; --muted: #4a5360; --line: #cfd4db; --accent: #0b4fb3; --mono: ui-monospace, "Cascadia Mono", Consolas, monospace; }
* { box-sizing: border-box; }
body { margin: 0; padding: 20px 12px; background: var(--bg); color: var(--text); font: 14px/1.45 system-ui, "Segoe UI", Roboto, sans-serif; }
.sheet { width: 100%; max-width: 1100px; margin: 0 auto; padding: 18px; background: var(--paper); border: 1px solid var(--line); }
.eyebrow { margin: 0 0 4px; color: var(--accent); font: 600 .75rem/1 var(--mono); letter-spacing: .08em; text-transform: uppercase; }
h1 { margin: 0; font-size: 1.5rem; line-height: 1.15; }
h2 { margin: 16px 0 6px; padding-bottom: 3px; border-bottom: 2px solid var(--text); font-size: .95rem; letter-spacing: .03em; text-transform: uppercase; }
.lead { margin: 6px 0 0; color: var(--muted); }
.facts { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 12px 0 0; padding: 0; list-style: none; }
.facts li { padding: 8px 10px; border: 1px solid var(--line); border-radius: 6px; min-width: 0; }
.facts b { display: block; font-size: 1.3rem; line-height: 1.2; }
.facts span { color: var(--muted); font-size: .78rem; }
.scroll { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: .82rem; }
th, td { padding: 4px 6px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
td.num, th.num { text-align: right; white-space: nowrap; }
td.ev, code { font-family: var(--mono); font-size: .78rem; }
progress { width: 100%; min-width: 60px; height: 10px; }
.cta { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 0 0; }
.btn { display: inline-flex; align-items: center; min-height: 44px; padding: 0 16px; border: 1px solid var(--accent); border-radius: 8px; color: var(--accent); font-weight: 600; text-decoration: none; }
.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.seal { margin: 0; padding: 7px 10px; border: 1px solid var(--line); border-radius: 6px; background: #f6f7f9; font: .78rem/1.5 var(--mono); overflow-wrap: anywhere; }
.small { margin: 6px 0 0; color: var(--muted); font-size: .78rem; }
@media (max-width: 640px) { .facts { grid-template-columns: repeat(2, 1fr); } .sheet { padding: 12px; } }
"""


@dataclass(frozen=True)
class Edge:
    kind: str  # "import" | "call"
    src: str  # repo-relative file
    line: int
    dst: str  # dotted target (module, or module.symbol for a call)
    dst_file: str

    @property
    def evidence(self) -> str:
        return f"{self.src}:{self.line} -> {self.dst}"

    def as_dict(self) -> dict:
        return {"kind": self.kind, "src": self.src, "line": self.line, "dst": self.dst, "dst_file": self.dst_file}


def module_name(rel: str) -> str:
    parts = rel[:-3].split("/") if rel.endswith(".py") else rel.split("/")
    if parts and parts[-1] == "__init__":
        parts = parts[:-1]
    return ".".join(parts)


def _doc(node: ast.AST) -> str:
    text = ast.get_docstring(node, clean=True) if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)) else None
    if not text:
        return ""
    first = text.strip().split("\n\n", 1)[0].replace("\n", " ")
    return first[:MAX_DOC_CHARS].replace('"""', "'''")


def _signature(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
    returns = f" -> {ast.unparse(node.returns)}" if node.returns is not None else ""
    return f"{prefix} {node.name}({ast.unparse(node.args)}){returns}:"


def _emit(body: list[ast.stmt], indent: str, out: list[str]) -> None:
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for deco in node.decorator_list:
                out.append(f"{indent}@{ast.unparse(deco)}")
            out.append(f"{indent}{_signature(node)}")
            doc = _doc(node)
            if doc:
                out.append(f'{indent}    """{doc}"""')
            out.append(f"{indent}    # ...")
        elif isinstance(node, ast.ClassDef):
            bases = ", ".join([*(ast.unparse(b) for b in node.bases), *(ast.unparse(k) for k in node.keywords)])
            out.append(f"{indent}class {node.name}({bases}):" if bases else f"{indent}class {node.name}:")
            doc = _doc(node)
            if doc:
                out.append(f'{indent}    """{doc}"""')
            before = len(out)
            _emit(node.body, indent + "    ", out)
            if len(out) == before:
                out.append(f"{indent}    # ...")


def skeleton(source: str) -> str | None:
    """Module docstring, class and function signatures with their first docstring paragraph; every body becomes `# ...`. None if it does not parse."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, RecursionError):
        return None
    out: list[str] = []
    doc = _doc(tree)
    if doc:
        out.append(f'"""{doc}"""')
    _emit(tree.body, "", out)
    return "\n".join(out) + "\n" if out else "# (no top-level definitions)\n"


def _defs(tree: ast.Module) -> set[str]:
    return {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}


def _longest_module(dotted: str, modules: dict[str, str]) -> str | None:
    parts = dotted.split(".")
    for size in range(len(parts), 0, -1):
        candidate = ".".join(parts[:size])
        if candidate in modules:
            return candidate
    return None


def build_edges(sources: dict[str, str]) -> tuple[list[Edge], dict[str, dict]]:
    """(edges, modules). `sources` maps repo-relative .py path -> text. Files that do not parse are listed in modules with parsed=False."""
    modules = {module_name(rel): rel for rel in sources}
    trees: dict[str, ast.Module] = {}
    info: dict[str, dict] = {}
    for rel, text in sources.items():
        try:
            trees[rel] = ast.parse(text)
            info[rel] = {"module": module_name(rel), "parsed": True, "defs": len(_defs(trees[rel]))}
        except (SyntaxError, ValueError, RecursionError):
            info[rel] = {"module": module_name(rel), "parsed": False, "defs": 0}
    defs = {module_name(rel): _defs(tree) for rel, tree in trees.items()}
    edges: dict[tuple, Edge] = {}

    def add(kind: str, src: str, line: int, dst: str, dst_mod: str) -> None:
        edges.setdefault((kind, src, line, dst), Edge(kind, src, line, dst, modules[dst_mod]))

    for rel, tree in sorted(trees.items()):
        me = module_name(rel)
        package = me.split(".") if rel.endswith("__init__.py") else me.split(".")[:-1]
        mod_alias: dict[str, str] = {}
        sym_alias: dict[str, tuple[str, str]] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    target = _longest_module(alias.name, modules)
                    if target and target != me:
                        add("import", rel, node.lineno, target, target)
                        if target == alias.name and (alias.asname or "." not in alias.name):
                            mod_alias[alias.asname or alias.name] = target  # `a.b.f()` through a dotted import is not guessed
            elif isinstance(node, ast.ImportFrom):
                base = ".".join(package[: max(0, len(package) - (node.level - 1))]) if node.level else ""
                base = ".".join(part for part in (base, node.module or "") if part)
                for alias in node.names:
                    sub = f"{base}.{alias.name}" if base else alias.name
                    if sub in modules and sub != me:
                        add("import", rel, node.lineno, sub, sub)
                        mod_alias[alias.asname or alias.name] = sub
                    elif base in modules and base != me:
                        add("import", rel, node.lineno, base, base)
                        sym_alias[alias.asname or alias.name] = (base, alias.name)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Name) and func.id in sym_alias:
                module, symbol = sym_alias[func.id]
                if symbol in defs.get(module, ()):
                    add("call", rel, node.lineno, f"{module}.{symbol}", module)
            elif isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id in mod_alias:
                module = mod_alias[func.value.id]
                if module in defs and func.attr in defs[module]:
                    add("call", rel, node.lineno, f"{module}.{func.attr}", module)
    return sorted(edges.values(), key=lambda e: (e.src, e.line, e.kind, e.dst)), info


def seal_of(edges: list[Edge]) -> str:
    return hashlib.sha256(json.dumps([e.as_dict() for e in edges], sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest()


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def render_html(edges: list[Edge], info: dict[str, dict], target_name: str) -> tuple[str, str]:
    """(page, seal). One offline file; the seal is the SHA-256 of the canonical edge list shown in it."""
    seal = seal_of(edges)
    out_deg: dict[str, int] = {}
    in_deg: dict[str, int] = {}
    for e in edges:
        out_deg[e.src] = out_deg.get(e.src, 0) + 1
        in_deg[e.dst_file] = in_deg.get(e.dst_file, 0) + 1
    top = max([*out_deg.values(), *in_deg.values(), 1])
    imports = sum(1 for e in edges if e.kind == "import")
    unparsed = sum(1 for v in info.values() if not v["parsed"])
    modules = "".join(
        f'<tr><td class="ev">{_esc(rel)}</td><td>{_esc(v["module"])}</td><td class="num">{v["defs"]}</td>'
        f'<td><progress max="{top}" value="{out_deg.get(rel, 0)}">{out_deg.get(rel, 0)}</progress> <span class="num">{out_deg.get(rel, 0)}</span></td>'
        f'<td><progress max="{top}" value="{in_deg.get(rel, 0)}">{in_deg.get(rel, 0)}</progress> <span class="num">{in_deg.get(rel, 0)}</span></td></tr>'
        for rel, v in sorted(info.items())) or '<tr><td colspan="5">Python modülü bulunamadı.</td></tr>'
    shown = edges[:MAX_EDGE_ROWS]
    rows = "".join(f'<tr><td>{"import" if e.kind == "import" else "çağrı"}</td><td class="ev">{_esc(e.evidence)}</td><td class="ev">{_esc(e.dst_file)}</td></tr>' for e in shown) \
        or '<tr><td colspan="3">Modüller arası bağlantı bulunamadı.</td></tr>'
    more = f'<p class="small">İlk {MAX_EDGE_ROWS} bağlantı gösteriliyor; toplam {len(edges)}. Mühür tüm listeyi kapsar.</p>' if len(edges) > MAX_EDGE_ROWS else ""
    page = f"""<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Kod Kanıt Haritası · VERITAS-GATE</title>
<style>{CSS}</style>
</head>
<body>
<main class="sheet">
<p class="eyebrow">VERITAS-GATE {_esc(__version__)} · yapay zekâsız yapı haritası</p>
<h1>Kod Kanıt Haritası</h1>
<p class="lead">{_esc(target_name)} klasöründeki Python modüllerinin gerçek import ve çağrı ilişkileri. Her satır kaynak dosyada bulunan bir ifadedir; tahmin yoktur, kod çalıştırılmadı.</p>
<ul class="facts">
<li><b>{len(info)}</b><span>Python modülü</span></li>
<li><b>{imports}</b><span>import bağlantısı</span></li>
<li><b>{len(edges) - imports}</b><span>çağrı bağlantısı</span></li>
<li><b>{len(info) - unparsed}/{len(info)}</b><span>ayrıştırılan dosya</span></li>
</ul>
<p class="cta"><a class="btn" href="#baglantilar">Bağlantı kanıtlarına git</a></p>
<h2>Modüller</h2>
<div class="scroll"><table><thead><tr><th>Dosya</th><th>Modül</th><th class="num">Tanım</th><th>Giden</th><th>Gelen</th></tr></thead><tbody>{modules}</tbody></table></div>
<h2 id="baglantilar">Bağlantılar ve kanıt etiketi</h2>
<div class="scroll"><table><thead><tr><th>Tür</th><th>Kanıt: kaynak.py:satır -&gt; hedef</th><th>Hedef dosya</th></tr></thead><tbody>{rows}</tbody></table></div>
{more}
<h2>Bütünlük mührü</h2>
<p class="seal">SHA-256 {_esc(seal)}</p>
<p class="small">Mühür, bu sayfadaki bağlantı listesinin kanonik JSON özetidir. Sayfa tek dosyadır: betik, dış kaynak ve satır içi stil içermez.</p>
</main>
</body>
</html>
"""
    return page, seal
