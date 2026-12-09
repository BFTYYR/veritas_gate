"""Build the one-page A4 security brief for a CISO / IT manager: `dist/site/ciso-brief.html`.

    python -m tools.build_ciso_brief [--out dist/site/ciso-brief.html] [--requests 500]

Single self-contained HTML file: inline CSS only, no script, no CDN, no web font, no inline style attribute, a Content-Security-Policy that
allows nothing but that CSS. The benchmark table is measured when the file is built (`bench.run_benchmark`, the same deterministic run as
`python -m veritas_gate bench`); nothing on the page is a typed-in number except the facts that are true by construction (the 127.0.0.1 bind,
the HKCU-only setup, the two SIEM formats). There are no customer names and no certifications: the compliance table says "mapping", not "certified".
The `@media print` rules fit the whole brief on one A4 sheet (print dialog: A4, margins "Default", background graphics off).
"""
from __future__ import annotations

import argparse
import platform
import sys
from pathlib import Path

from veritas_gate.bench.latency_bench import run_benchmark

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = ROOT / "dist" / "site" / "ciso-brief.html"

CSS = """
:root { color-scheme: light; --bg: #eef0f3; --paper: #fff; --text: #14181f; --muted: #4a5360; --line: #cfd4db; --accent: #0b4fb3; --ok: #0a7a4b; --mono: ui-monospace, "Cascadia Mono", Consolas, monospace; }
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; padding: 20px 12px; background: var(--bg); color: var(--text); font: 14px/1.45 system-ui, "Segoe UI", Roboto, sans-serif; font-variant-numeric: tabular-nums; }
.sheet { width: 100%; max-width: 210mm; margin: 0 auto; padding: 14mm 12mm; background: var(--paper); border: 1px solid var(--line); }
.eyebrow { margin: 0 0 4px; color: var(--accent); font: 600 .75rem/1 var(--mono); letter-spacing: .08em; text-transform: uppercase; }
h1 { margin: 0; font-size: 1.55rem; line-height: 1.15; }
h2 { margin: 14px 0 6px; padding-bottom: 3px; border-bottom: 2px solid var(--text); font-size: .95rem; letter-spacing: .03em; text-transform: uppercase; }
.lead { margin: 6px 0 0; color: var(--muted); font-size: .95rem; }
.facts { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 12px 0 0; padding: 0; list-style: none; }
.facts li { padding: 8px 10px; border: 1px solid var(--line); border-radius: 6px; min-width: 0; }
.facts b { display: block; font-size: 1.25rem; line-height: 1.2; }
.facts span { color: var(--muted); font-size: .78rem; }
.arch { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin: 0; padding: 0; list-style: none; }
.arch li { padding: 7px 10px; border: 1px solid var(--line); border-radius: 6px; font-size: .85rem; min-width: 0; }
.arch b { display: block; font-size: .88rem; }
table { width: 100%; border-collapse: collapse; font-size: .82rem; }
th, td { padding: 4px 6px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
td.num, th.num { text-align: right; white-space: nowrap; }
thead th { border-bottom: 1px solid var(--text); font-weight: 700; }
.setup { margin: 0; padding: 7px 10px; border: 1px solid var(--line); border-radius: 6px; background: #f6f7f9; font: .8rem/1.5 var(--mono); white-space: pre-wrap; overflow-wrap: anywhere; }
.small { margin: 6px 0 0; color: var(--muted); font-size: .78rem; }
.cta { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 0 0; }
.btn { display: inline-flex; align-items: center; min-height: 44px; padding: 0 16px; border: 1px solid var(--accent); border-radius: 8px; color: var(--accent); font-weight: 600; text-decoration: none; }
.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
@media (max-width: 640px) { .facts { grid-template-columns: repeat(2, 1fr); } .arch { grid-template-columns: 1fr; } .sheet { padding: 12px; } }
@page { size: A4; margin: 10mm; }
@media print {
  body { padding: 0; background: #fff; font-size: 9pt; line-height: 1.3; }
  .sheet { max-width: none; padding: 0; border: 0; }
  h1 { font-size: 15pt; }
  h2 { margin: 8px 0 4px; font-size: 8.5pt; }
  .lead { font-size: 8.5pt; }
  .facts { margin-top: 8px; gap: 6px; }
  .facts li { padding: 5px 8px; }
  .facts b { font-size: 11pt; }
  .arch li, th, td, .setup, .small { font-size: 7.5pt; }
  th, td { padding: 2px 5px; }
  .cta { display: none; }
}
"""

HTML = """<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'">
<title>VERITAS-GATE | Kurumsal Güvenlik Föyü (A4)</title>
<meta name="description" content="VERITAS-GATE teknik güvenlik föyü: yerel zero-egress proxy, MCP güvenlik duvarı, aktif pano nöbetçisi, ölçülmüş gecikme, tehdit ve uyumluluk eşlemesi.">
</head>
<body>
<main class="sheet">
<p class="eyebrow">Teknik güvenlik föyü · v3.2 · BT ve güvenlik yöneticisi için</p>
<h1>VERITAS-GATE: yapay zekâya giden veri çıkmadan maskelenir</h1>
<p class="lead">Yerel çalışan, tek Python 3.12 standart kütüphanesiyle gelen LLM gizlilik geçidi. Metin, dosya, pano ve MCP araç çağrısı modele ulaşmadan taranır; hassas değer jetona çevrilir, yanıt geri çözülür, her olay zincirli deftere yazılır.</p>
<ul class="facts" aria-label="Ölçülmüş özet">
  <li><b>@@P50@@ ms</b><span>istek başına p50 (maskeleme + geri çözme + defter)</span></li>
  <li><b>@@P99@@ ms</b><span>istek başına p99</span></li>
  <li><b>@@THROUGHPUT@@ istek/sn</b><span>@@REQUESTS@@ istekte ölçülen hız</span></li>
  <li><b>@@MISMATCH@@ hata</b><span>geri çözme sapması, defter zinciri @@CHAIN@@</span></li>
</ul>

<h2>Mimari</h2>
<ul class="arch">
  <li><b>Zero-egress yerel proxy</b>Yalnız 127.0.0.1 dinler; OpenAI ve Anthropic uç noktaları arasına girer. Sağlayıcı beyaz listesi ve fail-closed varsayılan (hata olursa istek geçmez).</li>
  <li><b>MCP JSON-RPC güvenlik duvarı</b>stdio MCP sunucusunun önüne girer: araç tanımı taraması, SHA-256 sabitleme, çıktıda dolaylı komut enjeksiyonu denetimi.</li>
  <li><b>Aktif pano nöbetçisi</b>Pano değişimini izler: denetim, uyarı veya otomatik maske modu. Gerçek değerler şifreli oturum kasasına yazılır; defterde ham veri yoktur.</li>
  <li><b>Office XML derin airlock</b>docx ve xlsx içinde bölünmüş IBAN ve TCKN birleştirilip maskelenir; dosya yapısı korunur, yerel kasadan geri alınır.</li>
</ul>

<h2>Ölçüm (@@REQUESTS@@ istek, bu dosya üretilirken koşuldu)</h2>
<table>
  <thead><tr><th scope="col">Aşama</th><th class="num" scope="col">p50 ms</th><th class="num" scope="col">p95 ms</th><th class="num" scope="col">p99 ms</th></tr></thead>
  <tbody>@@ROWS@@</tbody>
</table>
<p class="small">Ortam: Python @@PYTHON@@, @@SYSTEM@@. @@ENTITIES@@ hassas değer maskelendi; sentetik, sabit tohumlu veri; ağ yok. Kendi makinenizde yeniden ölçün: <code>python -m veritas_gate bench</code>.</p>

<h2>Tehdit ve uyumluluk eşlemesi</h2>
<table>
  <thead><tr><th scope="col">Konu</th><th scope="col">Önlem</th></tr></thead>
  <tbody>
    <tr><th scope="row">CVE-2026-30623</th><td>MCP sunucusu kabuk üzerinden başlatılmaz; yalnız izinli başlatıcı ikilileri (npx, uvx, python, node, docker, deno).</td></tr>
    <tr><th scope="row">MCP Tool Poisoning, Rug-Pull</th><td>Gizli talimat ve kodlanmış komut içeren tanım bloklanır; oturum içinde değişen tanım rug-pull sayılıp çalıştırılmaz.</td></tr>
    <tr><th scope="row">Markdown görsel işareti (beacon) ile sızdırma</th><td>Yanıttaki dış görsel ve bağlantı üzerinden veri sızdırma kalıpları tespit edilip engellenir.</td></tr>
    <tr><th scope="row">Kasa şifrelemesi</th><td>Geri yükleme kasası Windows DPAPI ile kullanıcı profiline bağlı şifrelenir; taşınabilir kipte parola (PBKDF2-HMAC-SHA256, HMAC doğrulamalı). Süresi dolan kasa silinir.</td></tr>
    <tr><th scope="row">Denetim kaydı</th><td>SHA-256 zincirli defter; tek satır değişirse zincir bozulur. Yalnız sayı ve özet tutulur, ham veri yoktur.</td></tr>
    <tr><th scope="row">SIEM çıktısı</th><td>OCSF 1.9.0 (JSONL) ve ArcSight CEF dışa aktarımı; yalnız sayılar ve özetler.</td></tr>
    <tr><th scope="row">KVKK, GDPR, ISO 42001</th><td>Defterden üretilen eşleme raporu (bilgilendirme amaçlı). Sertifika veya hukuki görüş değildir.</td></tr>
  </tbody>
</table>

<h2>30 saniyede kurulum, 0 yönetici yetkisi</h2>
<pre class="setup">python -m veritas_gate setup-env            # önce ne yapılacağını gösterir, hiçbir şey yazmaz
python -m veritas_gate setup-env --apply    # yalnız kullanıcı düzeyi iki değişken; önceki değerler yedeklenir
python -m veritas_gate serve                # geçit ve kokpit: http://127.0.0.1:8787
python -m veritas_gate setup-env --revert   # tek komutla birebir geri alma</pre>
<p class="small">Yalnız <code>OPENAI_BASE_URL</code> ve <code>ANTHROPIC_BASE_URL</code> değişir (HKCU\\Environment). API anahtarlarına dokunulmaz, okunmaz, yedeklenmez.</p>

<h2>Sınırlar (açık yazıyoruz)</h2>
<p class="small">Yalnızca geçitten geçen trafik korunur; 8 dedektör (IBAN, TCKN, kart, telefon, e-posta, anahtar, JWT, PEM) tanımlı kalıplara bakar, serbest metindeki her sırrı bulmayı vaat etmez. Bağımsız sızma testi ve sertifikasyon yoktur; pilotta kendi verinizle ölçüm alınır.</p>
<div class="cta"><a class="btn" href="index.html">Canlı simülatörü aç</a></div>
</main>
</body>
</html>
"""


def _rows(report: dict) -> str:
    names = {"tokenize": "Maskeleme", "detokenize": "Geri çözme", "ledger_append": "Defter kaydı", "total_per_request": "İstek başına toplam"}
    out = []
    for key, label in names.items():
        stat = report["latency_ms"][key]
        out.append(f'<tr><th scope="row">{label}</th><td class="num">{stat["p50"]:.3f}</td><td class="num">{stat["p95"]:.3f}</td><td class="num">{stat["p99"]:.3f}</td></tr>')
    return "".join(out)


def render(report: dict) -> str:
    total = report["latency_ms"]["total_per_request"]
    values = {
        "P50": f"{total['p50']:.3f}", "P99": f"{total['p99']:.3f}", "THROUGHPUT": f"{report['throughput_req_per_s']:.1f}",
        "REQUESTS": str(report["requests"]), "MISMATCH": str(report["round_trip_mismatches"]), "CHAIN": "geçerli" if report["ledger_chain_ok"] else "BOZUK",
        "ENTITIES": str(report["entities_masked"]), "ROWS": _rows(report), "PYTHON": report["environment"]["python"], "SYSTEM": platform.system(),
    }
    page = HTML
    for key, value in values.items():
        page = page.replace(f"@@{key}@@", value)
    page = page.replace("</head>", f"<style>{CSS}</style>\n</head>", 1)
    if "@@" in page:
        raise SystemExit("unfilled template marker in page")
    return page


def build(out: Path = DEFAULT_OUT, *, requests: int = 500, report: dict | None = None) -> Path:
    page = render(report or run_benchmark(requests))
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(page.encode("utf-8"))
    return out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="build dist/site/ciso-brief.html")
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument("--requests", type=int, default=500)
    args = parser.parse_args(argv)
    target = build(args.out, requests=args.requests)
    sys.stdout.write(f"{target} ({target.stat().st_size} bytes)\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
