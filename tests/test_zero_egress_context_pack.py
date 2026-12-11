"""`veritas-gate pack`: nothing sensitive in the pack or the map, strict mode refuses atomically, the token budget degrades to AST skeletons,
and the evidence map holds real `file:line` import and call edges. Hermetic: only tmp_path, no network, no screenshots."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

from tests.conftest import SECRETS
from veritas_gate.__main__ import main
from veritas_gate.pack import ast_map, context_packer

PEM_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj"
PEM = "-----BEGIN PRIVATE " "KEY-----\n" + PEM_BODY + "\n-----END PRIVATE " "KEY-----\n"
RAW = [*SECRETS.values(), "ayse.yilmaz", PEM_BODY, "532 123 45 67"]
IMPORT_LINE = "from src import util"


def make_repo(root: Path) -> Path:
    repo = root / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "secrets").mkdir()
    (repo / "node_modules").mkdir()
    (repo / ".env").write_text("OPENAI_API_KEY=" + SECRETS["apikey"] + "\n", encoding="utf-8")
    (repo / "secrets" / "k.pem").write_text(PEM, encoding="utf-8")
    (repo / "node_modules" / "x.js").write_text("module.exports = 1\n", encoding="utf-8")
    (repo / "bin.dat").write_bytes(b"\x00\x01\x02binary")
    (repo / "big.txt").write_text("x" * (context_packer.MAX_FILE_BYTES + 10), encoding="utf-8")
    (repo / "README.md").write_text("# Demo\nMusteri ayse.yilmaz@sirket-ornek.com ile gorusuldu.\n", encoding="utf-8")
    (repo / "src" / "util.py").write_text('"""Helpers."""\n\n\ndef helper(value: int = 3) -> int:\n    """Double it."""\n    return value * 2\n', encoding="utf-8")
    app = (f'"""Entry point."""\n{IMPORT_LINE}\nfrom src.util import helper\n\nIBAN = "{SECRETS["iban"]}"\nTCKN = "{SECRETS["tckn"]}"\nMAIL = "{SECRETS["email"]}"\n'
           f'CARD = "{SECRETS["card"]}"\nPHONE = "{SECRETS["phone"]}"\nKEY = "{SECRETS["apikey"]}"\n\n\ndef run() -> int:\n    util.helper(1)\n    return helper(2)\n')
    (repo / "src" / "app.py").write_text(app, encoding="utf-8")
    return repo


def blob(path: Path) -> bytes:
    return path.read_bytes()


def assert_clean(data: bytes) -> None:
    for piece in RAW:
        assert piece.encode("utf-8") not in data, piece


def run_cli(repo: Path, out: Path, *extra: str) -> int:
    return main(["pack", str(repo), "--out", str(out), *extra])


# ------------------------------------------------------------------------------------------------ privacy
@pytest.mark.parametrize("mode", ["mask", "fpe"])
def test_pack_and_map_hold_no_raw_secret_or_pii_and_skip_the_forbidden_files(tmp_path, capsys, mode):
    repo, out, page = make_repo(tmp_path), tmp_path / "out" / "pack.md", tmp_path / "out" / "map.html"
    assert run_cli(repo, out, "--map-out", str(page), "--redaction-mode", mode) == 0
    summary = json.loads(capsys.readouterr().out)
    assert_clean(blob(out))
    assert_clean(blob(page))
    text = out.read_text(encoding="utf-8")
    assert summary["skipped_sensitive"] == 5  # .env, secrets/, node_modules/, bin.dat, big.txt
    assert summary["redactions_applied"] >= 6 and summary["residual_unmasked"] == 0 and summary["files_omitted"] == 0
    assert "k.pem" not in text and "secrets" not in text.replace("sirket", "") and ".env" not in text and "node_modules" not in text
    assert not list((tmp_path / "out").glob("*.tmp")) and str(tmp_path) not in text  # no absolute path leaks
    if mode == "mask":
        assert "«VG:" in text


def test_pack_seal_matches_the_text_above_it_and_mask_mode_is_deterministic(tmp_path):
    repo = make_repo(tmp_path)
    for name in ("a.md", "b.md"):
        assert run_cli(repo, tmp_path / name) == 0
    first, second = (tmp_path / "a.md").read_text(encoding="utf-8"), (tmp_path / "b.md").read_text(encoding="utf-8")
    assert first == second
    head, _sep, tail = first.rpartition("SHA-256 (everything above): ")
    assert tail.strip() == hashlib.sha256(head.encode("utf-8")).hexdigest()
    summary = json.loads(re.search(r"```json\n(.*?)\n```", first, re.DOTALL).group(1))
    assert set(summary) >= {"files_full", "files_skeleton", "skipped_sensitive", "redactions_applied", "approx_tokens"}


# ------------------------------------------------------------------------------------------------ strict: atomic refusal
def test_strict_with_masking_disabled_refuses_with_exit_2_and_writes_zero_bytes(tmp_path, monkeypatch, capsys):
    repo, out, page = make_repo(tmp_path), tmp_path / "pack.md", tmp_path / "map.html"
    out.write_text("PREVIOUS CONTENT", encoding="utf-8")
    monkeypatch.setattr(context_packer, "mask_text", lambda text, vault: (text, 0))  # redaction switched off
    code = run_cli(repo, out, "--map-out", str(page), "--strict")
    err = capsys.readouterr().err
    assert code == 2 and "refused" in err and not any(piece in err for piece in RAW)
    assert out.read_text(encoding="utf-8") == "PREVIOUS CONTENT" and not page.exists() and not list(tmp_path.glob("*.tmp"))
    assert run_cli(repo, tmp_path / "loose.md") == 0  # the same broken masking without --strict still writes, and reports the residue
    assert json.loads(capsys.readouterr().out)["residual_unmasked"] > 0


def test_strict_refuses_an_explicitly_targeted_forbidden_path_and_non_strict_never_reads_it(tmp_path, capsys):
    repo = make_repo(tmp_path)
    for target in (repo / "secrets", repo / ".env", repo / "secrets" / "k.pem"):
        out = tmp_path / "x.md"
        assert run_cli(target, out, "--strict") == 2 and not out.exists()
        assert run_cli(target, out) == 0
        assert_clean(blob(out))
        assert json.loads(capsys.readouterr().out)["skipped_sensitive"] == 1
        out.unlink()


def test_strict_succeeds_when_masking_leaves_nothing_behind(tmp_path, capsys):
    repo, out = make_repo(tmp_path), tmp_path / "pack.md"
    assert run_cli(repo, out, "--strict") == 0 and json.loads(capsys.readouterr().out)["residual_unmasked"] == 0


def test_bad_arguments_exit_1_without_a_traceback_and_without_files(tmp_path, capsys):
    repo = make_repo(tmp_path)
    for extra in (["--max-tokens", "10"],):
        assert run_cli(repo, tmp_path / "o.md", *extra) == 1
    assert main(["pack", str(tmp_path / "nope"), "--out", str(tmp_path / "o.md")]) == 1
    assert "Traceback" not in capsys.readouterr().err and not (tmp_path / "o.md").exists()


# ------------------------------------------------------------------------------------------------ token budget
def big_repo(root: Path) -> Path:
    repo = root / "big"
    repo.mkdir()
    (repo / "README.md").write_text("# Big demo\n", encoding="utf-8")
    for index in range(6):
        funcs = "".join(f'def fn_{index}_{n}(a: int, b: str = "x") -> str:\n    """Function {index}-{n}."""\n    marker = "BODY_MARKER_{index}_{n}"\n'
                        f'    for item in range(a):\n        marker = marker + b + str(item) + "padding padding padding padding"\n    return marker\n\n\n' for n in range(24))
        (repo / f"mod_{index}.py").write_text(f'"""Module {index}."""\n\n\n{funcs}', encoding="utf-8")
    return repo


def test_a_tight_budget_degrades_large_py_files_to_ast_skeletons_and_never_overruns(tmp_path, capsys):
    repo = big_repo(tmp_path)
    assert run_cli(repo, tmp_path / "wide.md", "--max-tokens", "100000") == 0
    wide = json.loads(capsys.readouterr().out)
    assert wide["files_skeleton"] == 0 and wide["files_full"] == 7
    for budget in (3000, 1500):
        out = tmp_path / f"tight_{budget}.md"
        assert run_cli(repo, out, "--max-tokens", str(budget)) == 0
        summary, text = json.loads(capsys.readouterr().out), out.read_text(encoding="utf-8")
        assert context_packer.tokens_of(text) <= budget and summary["approx_tokens"] <= budget
        assert summary["files_skeleton"] >= 1 and summary["files_full"] < wide["files_full"]
        assert "# ..." in text and "def fn_" in text
        skeleton_sections = re.findall(r"### (mod_\d\.py) \[skeleton\]", text)
        assert skeleton_sections and all(f"BODY_MARKER_{name[4]}_0" not in text for name in skeleton_sections)
        assert "[full]" in text and "## Tree" in text and "SHA-256 (everything above)" in text


def test_skeleton_keeps_signatures_and_docstrings_but_drops_bodies():
    source = 'class A(Base):\n    """Doc A.\n\n    more"""\n    def m(self, x: int = 1) -> str:\n        return "SECRET_BODY"\n\n\nasync def f(y):\n    """Doc f."""\n    return y\n'
    text = ast_map.skeleton(source)
    assert "class A(Base):" in text and "def m(self, x: int=1) -> str:" in text and "async def f(y):" in text and "Doc f." in text and "# ..." in text
    assert "SECRET_BODY" not in text and "more" not in text
    assert ast_map.skeleton("def broken(:\n") is None


# ------------------------------------------------------------------------------------------------ evidence map
def test_the_map_holds_real_file_line_import_and_call_evidence_and_is_one_offline_file(tmp_path, capsys):
    repo, out, page = make_repo(tmp_path), tmp_path / "pack.md", tmp_path / "map.html"
    assert run_cli(repo, out, "--map-out", str(page)) == 0
    capsys.readouterr()
    app_lines = (repo / "src" / "app.py").read_text(encoding="utf-8").splitlines()
    import_line = app_lines.index(IMPORT_LINE) + 1
    from_line = app_lines.index("from src.util import helper") + 1
    call_util = next(i for i, line in enumerate(app_lines, 1) if "util.helper(1)" in line)
    call_helper = next(i for i, line in enumerate(app_lines, 1) if "return helper(2)" in line)
    html = page.read_text(encoding="utf-8")
    for label in (f"src/app.py:{import_line} -&gt; src.util", f"src/app.py:{from_line} -&gt; src.util", f"src/app.py:{call_util} -&gt; src.util.helper", f"src/app.py:{call_helper} -&gt; src.util.helper"):
        assert label in html, label
    edges, _info = ast_map.build_edges({"src/app.py": "\n".join(app_lines), "src/util.py": (repo / "src" / "util.py").read_text(encoding="utf-8")})
    assert {(e.kind, e.line, e.dst) for e in edges} == {("import", import_line, "src.util"), ("import", from_line, "src.util"), ("call", call_util, "src.util.helper"), ("call", call_helper, "src.util.helper")}
    assert ast_map.seal_of(edges) in html and "SHA-256" in html
    assert html.count("<h1") == 1 and 'class="btn"' in html and "default-src 'none'" in html


def test_the_map_has_no_script_cdn_inline_style_or_innerhtml(tmp_path):
    repo, page = make_repo(tmp_path), tmp_path / "map.html"
    assert run_cli(repo, tmp_path / "p.md", "--map-out", str(page)) == 0
    html = page.read_text(encoding="utf-8")
    assert "<script" not in html.lower() and "style=" not in html.split("</style>")[1] and "innerHTML" not in html
    assert not re.search(r"https?://|//cdn|<link|<img|@import|url\(", html)


def test_the_map_ignores_names_it_cannot_resolve_and_unparseable_files():
    edges, info = ast_map.build_edges({"a.py": "import os\nimport json as j\nj.dumps({})\n", "b.py": "def broken(:\n"})
    assert edges == [] and info["b.py"]["parsed"] is False and info["a.py"]["parsed"] is True


def test_the_pack_modules_are_pure_stdlib_and_never_shell_out():
    root = Path(context_packer.__file__).parent
    for name in ("context_packer.py", "ast_map.py"):
        source = (root / name).read_text(encoding="utf-8")
        assert "shell=True" not in source and "subprocess" not in source and "eval(" not in source and "exec(" not in source and "innerHTML" not in source.replace("innerHTML\" not", "")
        imported = set(re.findall(r"^(?:from|import) ([\w.]+)", source, re.MULTILINE))
        assert not {m for m in imported if m.split(".")[0] in {"socket", "urllib", "http", "requests", "ssl"}}
