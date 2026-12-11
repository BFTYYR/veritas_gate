"""One-click A4 "Shadow-AI risk report" for a CISO or owner, built only from the counts in `audit_ledger.db`.

Single self-contained HTML file: inline CSS only, no script, no CDN, no web font, no inline style attribute, a Content-Security-Policy that
allows nothing but that CSS. The page holds integers, entity-type names, app names and hosts; the database holds nothing else, so there is no
raw value to leak. The integrity seal is the SHA-256 of the canonical summary the page was rendered from: render the same window again and
the seal is identical, change one number and it is not.

    python -m veritas_gate audit-report --db audit_ledger.db --out shadow_ai_risk_report.html
"""
from __future__ import annotations

import hashlib
import html
import json
from datetime import UTC, datetime
from pathlib import Path

from veritas_gate import __version__
from veritas_gate.audit.audit_mode import SEVERITY, window_summary

SEVERITY_TR = {"critical": "Kritik", "high": "Yüksek", "medium": "Orta", "low": "Düşük"}
ENTITY_TR = {"PEM": "Özel anahtar (PEM)", "APIKEY": "API anahtarı", "JWT": "JWT oturum jetonu", "IBAN": "IBAN", "TCKN": "TC kimlik no", "CARD": "Banka kartı",
             "CUSTOM": "Kurum tanımlı veri", "PHONE": "Telefon", "EMAIL": "E-posta", "SOURCE_CODE": "Kaynak kod bloğu",
             "CONTRACT_CLAUSE": "Sözleşme maddesi", "AMOUNT": "Para tutarı", "REF": "Belge referans kodu"}

CSS = """
:root { color-scheme: light; --bg: #eef0f3; --paper: #fff; --text: #14181f; --muted: #4a5360; --line: #cfd4db; --accent: #0b4fb3; --mono: ui-monospace, "Cascadia Mono", Consolas, monospace; }
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; padding: 20px 12px; background: var(--bg); color: var(--text); font: 14px/1.45 system-ui, "Segoe UI", Roboto, sans-serif; font-variant-numeric: tabular-nums; }
.sheet { width: 100%; max-width: 210mm; margin: 0 auto; padding: 14mm 12mm; background: var(--paper); border: 1px solid var(--line); }
.eyebrow { margin: 0 0 4px; color: var(--accent); font: 600 .75rem/1 var(--mono); letter-spacing: .08em; text-transform: uppercase; }
h1 { margin: 0; font-size: 1.5rem; line-height: 1.15; }
h2 { margin: 14px 0 6px; padding-bottom: 3px; border-bottom: 2px solid var(--text); font-size: .95rem; letter-spacing: .03em; text-transform: uppercase; }
.lead { margin: 6px 0 0; color: var(--muted); font-size: .95rem; }
.facts { display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px; margin: 12px 0 0; padding: 0; list-style: none; }
.facts li { padding: 8px 10px; border: 1px solid var(--line); border-radius: 6px; min-width: 0; }
.facts b { display: block; font-size: 1.3rem; line-height: 1.2; }
.facts span { color: var(--muted); font-size: .78rem; }
table { width: 100%; border-collapse: collapse; font-size: .82rem; }
th, td { padding: 4px 6px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; overflow-wrap: anywhere; }
td.num, th.num { text-align: right; white-space: nowrap; }
thead th { border-bottom: 1px solid var(--text); font-weight: 700; }
progress { width: 100%; min-width: 60px; height: 10px; }
.telemetry { margin: 10px 0 0; font-size: .85rem; }
.warn { display: inline-block; margin-left: 6px; padding: 1px 8px; border: 1px solid #b26a00; border-radius: 4px; background: #fff3d6; color: #6b3f00; font-weight: 600; }
.cta { display: flex; flex-wrap: wrap; gap: 8px; margin: 14px 0 0; }
.btn { display: inline-flex; align-items: center; min-height: 44px; padding: 0 16px; border: 1px solid var(--accent); border-radius: 8px; color: var(--accent); font-weight: 600; text-decoration: none; }
.btn:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }
.steps { margin: 0; padding-left: 1.2em; font-size: .88rem; }
.steps li { margin: 0 0 4px; }
.seal { margin: 0; padding: 7px 10px; border: 1px solid var(--line); border-radius: 6px; background: #f6f7f9; font: .78rem/1.5 var(--mono); overflow-wrap: anywhere; }
.small { margin: 6px 0 0; color: var(--muted); font-size: .78rem; }
.lock-row { margin: 0; padding: 7px 10px; border: 1px solid var(--line); border-radius: 6px; font-size: .85rem; }
.lock-row.tampered { border-color: #a40e26; background: #fde8ec; color: #6e0818; font-weight: 700; }
@media (max-width: 640px) { .facts { grid-template-columns: repeat(2, 1fr); } .sheet { padding: 12px; } }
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
  th, td, .steps, .seal, .small { font-size: 7.5pt; }
  .cta { display: none; }
  h2, table, .seal { break-inside: avoid; }
}
"""


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def seal_of(summary: dict) -> str:
    return hashlib.sha256(json.dumps(summary, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode("ascii")).hexdigest()


def aegis_block(lock: dict) -> dict:
    """The part of an aegis_seal result that the report seal covers: status, locked_files, verdict, seal_short."""
    block = {"status": lock["status"], "locked_files": lock["locked_files"], "verdict": lock.get("verdict", ""), "seal_short": lock["seal_short"]}
    return {**block, "signer_kid": lock["kid"]} if lock.get("kid") else block  # a signed lock also seals who signed it


def _entity_rows(summary: dict) -> str:
    if not summary["by_entity"]:
        return '<tr><td colspan="4">Bu pencerede tespit edilen veri çıkışı yok.</td></tr>'
    out = []
    for entity, count in summary["by_entity"].items():
        out.append(f'<tr><td>{_esc(ENTITY_TR.get(entity, entity))}</td><td>{_esc(SEVERITY_TR[SEVERITY.get(entity, "medium")])}</td>'
                   f'<td class="num">{count}</td><td class="num">{100 * count // max(1, summary["totals"]["leaks"])}%</td></tr>')
    return "".join(out)


def _app_rows(summary: dict) -> str:
    if not summary["apps"]:
        return '<tr><td colspan="5">Uygulama kaydı yok.</td></tr>'
    out = []
    for row in summary["apps"][:12]:
        kinds = ", ".join(f"{ENTITY_TR.get(kind, kind)} {n}" for kind, n in row["by_entity"].items())
        out.append(f'<tr><td>{_esc(row["app"])}</td><td>{_esc(", ".join(row["hosts"]))}</td><td>{_esc(kinds)}</td>'
                   f'<td class="num">{row["total"]}</td><td><progress max="100" value="{row["score"]}">{row["score"]}</progress> <span class="num">{row["score"]}</span></td></tr>')
    return "".join(out)


def _supply_chain_block(lock: dict | None) -> str:
    """Supply-Chain Lock Status row. Absent summary: no block. NOT_CONFIGURED stays quiet; only a bad seal is an alarm."""
    if lock is None:
        return ""
    status = lock["status"]
    if status == "TAMPERED":
        text = "<b>ALARM: kilit mührü doğrulanamadı.</b> Bağımlılık kilidi değiştirilmiş veya bozuk; dağıtımı durdurun ve kilidi yeniden üretin."
    elif status in {"VERIFIED", "VERIFIED_SIGNED"}:
        verdict = f' · karar {_esc(lock["verdict"])}' if lock.get("verdict") else ""
        signed = f' · P-256 imzalı (anahtar {_esc(lock.get("kid", ""))})' if status == "VERIFIED_SIGNED" else ""
        text = f'Doğrulandı{signed} · {lock["locked_files"]} kilitli dosya · {lock["capability_count"]} yetenek{verdict} · mühür {_esc(lock["seal_short"])}'
    else:
        text = "Kilit dosyası tanımlı değil (isteğe bağlı)."
    cls = "lock-row tampered" if status == "TAMPERED" else "lock-row"
    return f'<h2>Supply-Chain Lock Status</h2>\n<p class="{cls}" data-state="{_esc(status)}">{text}</p>'


def _regulation_block(summary: dict, seal: str) -> str:
    """Regulation mapping summary: which numbers in this report are technical evidence for which obligation. Not legal advice."""
    totals, meta = summary["totals"], summary["telemetry"]
    rows = (
        ("KVKK Madde 12", "Veri güvenliği: yetkisiz aktarımın önlenmesi",
         f'{totals["leaks"]} hassas değer çıkışı ve {totals["distinct_values"]} farklı parmak izi sayıldı; ham değer tutulmadı.'),
        ("KVKK Madde 12", "Denetim izi ve bütünlük", f'Telemetri bütünlüğü %{meta["completeness_pct"]}; rapor SHA-256 mühürlü ({seal[:12]}).'),
        ("EU AI Act Madde 50 · 2 Ağustos 2026", "Şeffaflık ve yapay zekâ envanteri",
         f'{len(summary["apps"])} uygulama ve {len(summary["by_host"])} yapay zekâ hedefi listelendi; envanter girdisi olarak kullanılabilir.'),
        ("EU AI Act · 2 Aralık 2026", "Yasaklı uygulamalar",
         "Erişilen uygulamalar ve hedefler listelendi; kullanım amacının sınıflandırması kurumun sorumluluğundadır."),
    )
    body = "".join(f"<tr><td>{_esc(law)}</td><td>{_esc(topic)}</td><td>{_esc(evidence)}</td></tr>" for law, topic, evidence in rows)
    return (f'<h2>Regülasyon Eşleme Özeti</h2>\n<table><thead><tr><th>Düzenleme</th><th>Konu</th><th>Bu raporun teknik kanıtı</th></tr></thead><tbody>{body}</tbody></table>\n'
            '<p class="small">Bu tablo hukuki görüş değil, teknik kanıt eşlemesidir; madde numaralarını ve tarihleri hukuk danışmanınızla teyit edin.</p>')


def _telemetry_line(summary: dict) -> str:
    """Telemetry integrity: how many observed requests were really scanned. Any drop turns the line into a visible warning."""
    meta = summary["telemetry"]
    line = f'Telemetri bütünlüğü: <b>%{meta["completeness_pct"]}</b> · {meta["written"]}/{meta["received"]} olay işlendi.'
    if meta["dropped"] > 0:
        line += f' <span class="warn">Uyarı: {meta["dropped"]} olay düştü; sayılar eksik olabilir.</span>'
    return f'<p class="telemetry">{line}</p>'


def render(summary: dict, generated_at: datetime | None = None, supply_chain: dict | None = None) -> tuple[str, str]:
    """(HTML, seal). `generated_at` only labels the page; the seal covers the summary and, when `supply_chain` (an aegis_seal result) is given,
    the AEGIS status, locked file count, verdict and short seal too, so editing the Supply-Chain row by hand no longer matches the seal."""
    stamp = (generated_at or datetime.now(UTC)).strftime("%d.%m.%Y %H:%M UTC")
    totals = summary["totals"]
    seal = seal_of(summary if supply_chain is None else {**summary, "aegis": aegis_block(supply_chain)})
    top = ", ".join(f'{_esc(row["app"])} ({row["score"]})' for row in summary["apps"][:3]) or "kayıt yok"
    categories = "".join(f'<tr><td>{_esc(item["name"])}</td><td class="num">{item["count"]}</td></tr>' for item in summary["categories"])
    page = f"""<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>Shadow-AI Risk Raporu · VERITAS-GATE</title>
<style>{CSS}</style>
</head>
<body>
<main class="sheet">
<p class="eyebrow">VERITAS-GATE {_esc(__version__)} · pasif denetim · yönetici özeti</p>
<h1>Shadow-AI Risk Raporu</h1>
<p class="lead">Son {summary["days"]} gün, {_esc(summary["since"][:10])} – {_esc(summary["until"][:10])}. Çalışanlar engellenmeden izlendi; rapor yalnız sayıları içerir, hiçbir ham değer içermez.</p>
<ul class="facts">
<li><b>{totals["leaks"]}</b><span>dışarı çıkmak istenen hassas değer</span></li>
<li><b>{totals["distinct_values"]}</b><span>farklı değer (parmak izi sayısı)</span></li>
<li><b>{len(summary["apps"])}</b><span>uygulama</span></li>
<li><b>{totals["score"]}/100</b><span>maruziyet skoru: {_esc(totals["score_label"])}</span></li>
</ul>
{_telemetry_line(summary)}
<p class="cta"><a class="btn" href="#gecis">Önerilen geçiş planına git</a></p>
<h2>Yönetici özeti</h2>
<p class="lead">{totals["leaks"]} hassas değer {len(summary["by_host"])} yapay zekâ hedefine gitmeye çalıştı. En riskli üç uygulama: {top}. Skor 0–100 arasıdır ve ağırlıklı sayımdan tamsayı hesapla çıkar: kritik ×10, yüksek ×6, orta ×3, düşük ×1.</p>
<h2>Veri sınıfı dağılımı</h2>
<table><thead><tr><th>Veri sınıfı</th><th>Önem</th><th class="num">Adet</th><th class="num">Pay</th></tr></thead><tbody>{_entity_rows(summary)}</tbody></table>
<h2>Uygulama bazlı risk matrisi</h2>
<table><thead><tr><th>Uygulama</th><th>Hedef</th><th>Veri sınıfları</th><th class="num">Adet</th><th>Skor</th></tr></thead><tbody>{_app_rows(summary)}</tbody></table>
<h2>KVKK / GDPR maruziyet kırılımı</h2>
<table><thead><tr><th>Kategori</th><th class="num">Adet</th></tr></thead><tbody>{categories}</tbody></table>
<p class="small">Bu kırılım bir hukuki değerlendirme değil, hangi veri ailesinin kaç kez çıkmak istediğinin sayımıdır; kişisel veri işleme yükümlülüklerinin sınıflandırmasını hukuk danışmanınız yapmalıdır.</p>
{_regulation_block(summary, seal)}
<h2 id="gecis">Önerilen üç aşamalı geçiş</h2>
<ol class="steps">
<li><b>Pasif denetim (ilk 14 gün):</b> <code>veritas-gate serve --mode audit-only</code>. Kimse engellenmez, bu rapor her hafta yenilenir.</li>
<li><b>Biçim koruyan maskeleme:</b> <code>--redaction-mode fpe</code>. Model sahte ama geçerli biçimli değer görür, yanıtta gerçek değer geri gelir.</li>
<li><b>Zorlama:</b> <code>--mode enforce</code>. Yüksek riskli sır ve kimlikler çıkış yapmadan durdurulur.</li>
</ol>
{_supply_chain_block(supply_chain)}
<h2>Bütünlük mührü</h2>
<p class="seal">SHA-256 {_esc(seal)}</p>
<p class="small">Mühür, bu sayfanın üretildiği özet verinin{" ve AEGIS kilit durumunun" if supply_chain is not None else ""} SHA-256 değeridir. Aynı pencere yeniden üretilirse aynı mühür çıkar. Oluşturma: {_esc(stamp)}. Veritabanı: yalnız tür, sayı, 8 hane parmak izi ve önem derecesi tutar.</p>
</main>
</body>
</html>
"""
    return page, seal


def build(db_path: Path | str, out_path: Path | str, days: int = 7, now: datetime | None = None, supply_chain: dict | None = None) -> tuple[Path, str]:
    """Read the window, write the page (UTF-8) and return (path, seal)."""
    summary = window_summary(db_path, days=days, now=now)
    page, seal = render(summary, now, supply_chain)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8", newline="\n")
    return out, seal
