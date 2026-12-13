"""7-Day Passive Shadow-AI Pilot pack for one company: three files, no network, sealed.

    python -B -m veritas_gate pilot-kit --company "Acme A.Ş." --out-dir pilot_acme [--json]

Writes `pilot_overview_a4.html` (A4 one-pager for the decision maker), `it_quickstart.md` (the commands for the IT person) and
`pilot_manifest.json` (SHA-256 of both files and a seal over the manifest body). The page has no script, no external file, no CDN, no
`style` attribute (one `<style>` block, like every VERITAS-GATE report) and the company name is HTML-escaped wherever it appears.
Only the standard library is used.
"""
from __future__ import annotations

import hashlib
import html
import json
import re
import unicodedata
from pathlib import Path

from veritas_gate import __version__
from veritas_gate.audit.shadow_report import CSS

PHONE_CSS = "@media (max-width: 640px) { p, li, td, th, span { font-size: 1rem; } .facts b { font-size: 1.4rem; } }\n"
SCHEMA = "veritas.pilot_kit/1"
OVERVIEW, QUICKSTART, MANIFEST = "pilot_overview_a4.html", "it_quickstart.md", "pilot_manifest.json"
MAX_COMPANY = 80
_REFUSED_DIRS = frozenset({"secrets", ".ssh", ".git", ".gnupg"})

DAYS = (
    ("1. gün", "Kurulum", "Her bilgisayara yalnız izleme kipinde (audit-only) kurulur; hiçbir istek engellenmez."),
    ("2. gün", "Toplama başlar", "Uç noktalar yalnız olay sayılarını ve 8 haneli parmak izlerini merkezi toplayıcıya gönderir."),
    ("3. gün", "İlk kontrol", "BT, filo özetinde her uç noktanın göründüğünü ve kayıt zincirinin geçerli olduğunu doğrular."),
    ("4. gün", "Sessiz gözlem", "Çalışanlara müdahale yoktur; yalnız hangi yapay zeka uygulamalarına hangi veri sınıfının gittiği sayılır."),
    ("5. gün", "Departman kırılımı", "En riskli departmanlar ve uygulamalar ağırlıklı yük ile sıralanır."),
    ("6. gün", "Bütünlük kontrolü", "verify-chain ile kayıt zincirinin değiştirilmediği, silinmediği ve araya kayıt eklenmediği kanıtlanır."),
    ("7. gün", "Mühürlü rapor", "Yönetime A4 filo raporu verilir; rapor mühürlüdür ve ham değer içermez."),
)
COLLECTED = (
    ("Toplanan", "Veri sınıfı adı (ör. IBAN, e-posta), adet, uygulama adı, hedef sunucu adı, zaman, 8 haneli parmak izi."),
    ("Toplanmayan", "Metin, dosya içeriği, ham IBAN/kart/kimlik numarası, anahtar, parola, ekran görüntüsü."),
    ("Engellenen", "Hiçbir şey. Pilot pasiftir; çalışanların işi kesilmez."),
)


class PilotKitError(ValueError):
    """The company name or the output folder was refused."""


def clean_company(company: str) -> str:
    if not isinstance(company, str):
        raise PilotKitError("--company must be text")
    name = " ".join(company.split())
    if not name or len(name) > MAX_COMPANY:
        raise PilotKitError(f"--company must be 1 to {MAX_COMPANY} characters")
    if any(unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Co", "Cn"} for ch in name):
        raise PilotKitError("--company must not contain control or invisible characters")
    return name


def safe_out_dir(raw: str) -> Path:
    """The output folder, refusing parent-folder segments, NUL, a file or a link in place of a folder, and secret or repository folders."""
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise PilotKitError("--out-dir is required")
    parts = [p for p in re.split(r"[\\/]+", raw) if p]
    if ".." in parts:
        raise PilotKitError("--out-dir must not contain '..'")
    if any(p.lower() in _REFUSED_DIRS for p in parts):
        raise PilotKitError("--out-dir must not be a secrets or repository folder")
    target = Path(raw)
    for candidate in (target, *target.parents):
        if candidate.is_symlink():
            raise PilotKitError("--out-dir must not pass through a symbolic link")
    if target.exists() and not target.is_dir():
        raise PilotKitError("--out-dir exists and is not a folder")
    return target


def _md(text: str) -> str:
    """Company name as inert Markdown text: HTML and Markdown specials become entities or escapes."""
    return html.escape(re.sub(r"([\\`*_{}\[\]()#+!|~-])", r"\\\1", text), quote=True)


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def render_quickstart(company: str) -> str:
    name = _md(company)
    return f"""# 7 Günlük Pasif Shadow-AI Pilotu · BT Hızlı Başlangıç

Kurum: {name} · VERITAS-GATE {__version__}

Pilot yalnız izler: hiçbir istek engellenmez, ham değer saklanmaz. Her komut bu klasörde bir kez çalıştırılır.

## 1. Merkezi toplayıcı (bir sunucu veya bir PC)

```
set VERITAS_COLLECTOR_TOKEN=en-az-16-karakterlik-gizli-deger
python -B -m veritas_gate collector-serve --db fleet.db --port 8899
```

## 2. Her uç nokta (kurulum önce deneme çalıştırmasıdır; --apply yazar)

```
python -B -m veritas_gate install --mode audit-only
python -B -m veritas_gate install --mode audit-only --apply
python -B -m veritas_gate serve --mode audit-only --collector-url http://TOPLAYICI:8899 --endpoint-id PC-ADI --department DEPARTMAN
```

## 3. Üçüncü gün: ilk kontrol

```
python -B -m veritas_gate verify-chain --db fleet.db --json
```

Beklenen: `CHAIN_VALID` ve çıkış kodu 0. `CHAIN_TAMPERED` çıkış kodu 2 verir ve bozulan kaydın sıra numarasını yazar.

## 4. Yedinci gün: mühürlü rapor

```
python -B -m veritas_gate fleet-report --db fleet.db --out fleet_a4.html
python -B -m veritas_gate audit-report --db audit_ledger.db --out shadow_ai_risk_report.html --days 7
```

`fleet_a4.html` kayıt zinciri durumunu ve SHA-256 mührünü içerir. Aynı veri tabanından aynı mühür çıkar.

## 5. İsteğe bağlı: yapay zeka aracından salt okunur sorgu

```
python -B -m veritas_gate mcp-serve --db fleet.db --root .
```

Üç salt okunur araç sunar: metin tarama (yalnız sayılar ve maskeli önizleme), AEGIS kilit imzası doğrulama, zincir durumu. Port açmaz; stdio kullanır.

## Bu paketin bütünlüğü

`pilot_manifest.json` iki dosyanın SHA-256 değerlerini ve bir mührü taşır. Dosyalardan biri değişirse değerler uyuşmaz.
"""


def render_overview(company: str, pack_id: str) -> str:
    name = html.escape(company, quote=True)
    days = "".join(f"<tr><td>{html.escape(d)}</td><td>{html.escape(t)}</td><td>{html.escape(w)}</td></tr>" for d, t, w in DAYS)
    rows = "".join(f"<tr><td>{html.escape(k)}</td><td>{html.escape(v)}</td></tr>" for k, v in COLLECTED)
    return f"""<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>7 Günlük Pasif Shadow-AI Pilotu · {name}</title>
<style>{CSS}{PHONE_CSS}</style>
</head>
<body>
<main class="sheet">
<p class="eyebrow">VERITAS-GATE {html.escape(__version__)} · pilot paketi</p>
<h1>7 Günlük Pasif Shadow-AI Pilotu</h1>
<p class="lead">{name} için hazırlandı. Yedi gün boyunca çalışanların yapay zeka araçlarına hangi hassas veri sınıflarını göndermek istediği sayılır; kimse engellenmez ve hiçbir ham değer saklanmaz.</p>
<ul class="facts">
<li><b>7</b><span>gün, pasif izleme</span></li>
<li><b>0</b><span>engellenen istek</span></li>
<li><b>0</b><span>saklanan ham değer</span></li>
<li><b>1</b><span>mühürlü A4 rapor</span></li>
</ul>
<p class="cta"><a class="btn" href="#plan">Yedi günlük plana git</a></p>
<h2 id="plan">Yedi günlük plan</h2>
<table><thead><tr><th>Gün</th><th>Adım</th><th>Ne olur</th></tr></thead><tbody>{days}</tbody></table>
<h2>Ne toplanır, ne toplanmaz</h2>
<table><thead><tr><th>Başlık</th><th>Ayrıntı</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Kanıt</h2>
<p class="lock-row">Her olay bir öncekinin SHA-256 değerine bağlanır; 7. gün raporu zincir durumunu (CHAIN_VALID veya CHAIN_TAMPERED) ve bir bütünlük mührünü taşır. BT komutları it_quickstart.md dosyasındadır.</p>
<h2>Paket kimliği</h2>
<p class="seal">SHA-256 {pack_id}</p>
<p class="small">Paket kimliği; sürüm, kurum adı ve BT hızlı başlangıç dosyasının SHA-256 değerinden türetilir. Uyum eşlemesi hukuki görüş değildir.</p>
</main>
</body>
</html>
"""


def build(company: str, out_dir: str | Path) -> dict:
    """Write the three files and return the manifest (with its seal and the written paths under `paths`)."""
    name = clean_company(company)
    folder = safe_out_dir(str(out_dir))
    quickstart = render_quickstart(name).encode("utf-8")
    pack_id = _sha(_canonical({"schema": SCHEMA, "version": __version__, "company": name, "quickstart_sha256": _sha(quickstart)}))
    overview = render_overview(name, pack_id).encode("utf-8")
    body = {"schema": SCHEMA, "version": __version__, "company": name, "pack_id": pack_id,
            "files": [{"name": OVERVIEW, "bytes": len(overview), "sha256": _sha(overview)}, {"name": QUICKSTART, "bytes": len(quickstart), "sha256": _sha(quickstart)}]}
    manifest = {**body, "seal": _sha(_canonical(body))}
    folder.mkdir(parents=True, exist_ok=True)
    (folder / OVERVIEW).write_bytes(overview)
    (folder / QUICKSTART).write_bytes(quickstart)
    (folder / MANIFEST).write_bytes((json.dumps(manifest, ensure_ascii=True, indent=2, sort_keys=True) + "\n").encode("ascii"))
    return {**manifest, "paths": [str(folder / OVERVIEW), str(folder / QUICKSTART), str(folder / MANIFEST)]}


def verify(folder: str | Path) -> dict:
    """Re-hash a written pack: `{"ok": bool, "problems": [...]}`. Used by the tests; a changed file or manifest is named."""
    base = Path(folder)
    problems: list[str] = []
    try:
        manifest = json.loads((base / MANIFEST).read_text(encoding="utf-8"))
        body = {k: v for k, v in manifest.items() if k != "seal"}
        if manifest.get("seal") != _sha(_canonical(body)):
            problems.append("seal")
        for item in manifest["files"]:
            if _sha((base / item["name"]).read_bytes()) != item["sha256"]:
                problems.append(item["name"])
    except (OSError, ValueError, KeyError, TypeError):
        problems.append("manifest")
    return {"ok": not problems, "problems": problems}
