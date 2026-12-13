"""Fleet A4 CISO risk report: one sealed page for a company of 10-250 computers, from the 0-PII fleet database.

    python -B -m veritas_gate fleet-report --db fleet.db --out fleet_a4.html

Integers only (score 0-100, AEGIS compliance as n/m and a whole percent). No script, no external file, no inline style attribute, no raw value: the
database holds none. The seal is the SHA-256 of the canonical summary, so the same database always gives the same seal.
"""
from __future__ import annotations

import html
from datetime import UTC, datetime
from pathlib import Path

from veritas_gate import __version__
from veritas_gate.audit.audit_mode import SEVERITY, score_label
from veritas_gate.audit.shadow_report import CSS, ENTITY_TR, SEVERITY_TR
from veritas_gate.collector.store import FleetStore, seal_of


def _esc(value: object) -> str:
    return html.escape(str(value), quote=True)


def _rows(items: list[dict], columns: tuple[str, ...], numeric: tuple[str, ...]) -> str:
    if not items:
        return f'<tr><td colspan="{len(columns)}">kayıt yok</td></tr>'
    return "".join("<tr>" + "".join(f'<td class="num">{_esc(item[c])}</td>' if c in numeric else f"<td>{_esc(item[c])}</td>" for c in columns) + "</tr>" for item in items)


def _entity_rows(summary: dict) -> str:
    total = sum(item["count"] for item in summary["entities"]) or 1
    return "".join(
        f'<tr><td>{_esc(ENTITY_TR.get(item["name"], item["name"]))}</td><td>{_esc(SEVERITY_TR.get(SEVERITY.get(item["name"], "medium"), "Orta"))}</td>'
        f'<td class="num">{item["count"]}</td><td class="num">{100 * item["count"] // total}%</td></tr>' for item in summary["entities"]
    ) or '<tr><td colspan="4">kayıt yok</td></tr>'


def _chain_section(summary: dict) -> str:
    """Hash-chain status of the fleet ledger (absent for a summary built without a database: the section is simply left out)."""
    status = summary.get("chain")
    if not status:
        return ""
    verdict = {"CHAIN_VALID": "Zincir doğrulandı: hiçbir kayıt değiştirilmemiş, silinmemiş veya araya eklenmemiş.",
               "CHAIN_TAMPERED": "UYARI: zincir bozuk; kayıtlardan biri değiştirilmiş, silinmiş veya araya eklenmiş.",
               "CHAIN_UNINITIALIZED": "Zincir henüz başlatılmadı (eski sürüm veri tabanı)."}.get(status["status"], "Zincir durumu bilinmiyor.")
    return (f'<h2>Kayıt zinciri</h2>\n<p class="lock-row">{_esc(status["status"])} · {status["count"]} kayıt · uç hash {_esc(status["tip16"])}. {_esc(verdict)} '
            "Her olay, bir öncekinin SHA-256 değerine bağlıdır (SHA-256(önceki + olay)); bu durum mühre dahildir.</p>\n")


def render(summary: dict, generated_at: datetime | None = None) -> tuple[str, str]:
    stamp = (generated_at or datetime.now(UTC)).strftime("%d.%m.%Y %H:%M UTC")
    seal = seal_of(summary)
    aegis = summary["aegis"]
    riskiest = ", ".join(f'{_esc(item["name"])} ({item["weighted"]})' for item in summary["departments"][:3]) or "kayıt yok"
    page = f"""<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<title>Filo Shadow-AI Risk Raporu · VERITAS-GATE</title>
<style>{CSS}</style>
</head>
<body>
<main class="sheet">
<p class="eyebrow">VERITAS-GATE {_esc(__version__)} · filo denetimi · CISO özeti</p>
<h1>Filo Shadow-AI Risk Raporu</h1>
<p class="lead">{summary["endpoints"]} uç nokta, {summary["events"]} olay kaydı. Uç noktalar engellenmeden izlendi; rapor yalnız sayıları ve 8 haneli parmak izlerinden türeyen toplamları içerir, hiçbir ham değer içermez.</p>
<ul class="facts">
<li><b>{summary["endpoints"]}</b><span>aktif uç nokta</span></li>
<li><b>{summary["leaks"]}</b><span>dışarı çıkmak istenen hassas değer</span></li>
<li><b>{summary["score"]}/100</b><span>filo maruziyet skoru: {_esc(score_label(summary["score"]))}</span></li>
<li><b>{aegis["verified"]}/{aegis["endpoints"]}</b><span>AEGIS kilidi doğrulanmış uç nokta (%{aegis["pct"]})</span></li>
</ul>
<p class="cta"><a class="btn" href="#detay">Departman ve uç nokta ayrıntısına git</a></p>
<h2>Yönetici özeti</h2>
<p class="lead">En riskli departmanlar (ağırlıklı yük): {riskiest}. Skor, uç nokta başına düşen ağırlıklı yükün 0–100 aralığına tamsayı hesapla taşınmasıdır: kritik ×10, yüksek ×6, orta ×3, düşük ×1; yarı nokta 150.</p>
<h2 id="detay">En riskli 3 departman</h2>
<table><thead><tr><th>Departman</th><th class="num">Uç nokta</th><th class="num">Adet</th><th class="num">Ağırlıklı yük</th></tr></thead><tbody>{_rows(summary["departments"], ("name", "endpoints", "count", "weighted"), ("endpoints", "count", "weighted"))}</tbody></table>
<h2>En riskli 3 uç nokta</h2>
<table><thead><tr><th>Uç nokta</th><th class="num">Adet</th><th class="num">Ağırlıklı yük</th></tr></thead><tbody>{_rows(summary["top_endpoints"], ("name", "count", "weighted"), ("count", "weighted"))}</tbody></table>
<h2>Veri sınıfı dağılımı</h2>
<table><thead><tr><th>Veri sınıfı</th><th>Önem</th><th class="num">Adet</th><th class="num">Pay</th></tr></thead><tbody>{_entity_rows(summary)}</tbody></table>
<h2>Uygulama kırılımı</h2>
<table><thead><tr><th>Uygulama</th><th class="num">Adet</th><th class="num">Ağırlıklı yük</th></tr></thead><tbody>{_rows(summary["apps"], ("name", "count", "weighted"), ("count", "weighted"))}</tbody></table>
<h2>AEGIS kilit uyumu</h2>
<p class="lock-row">{aegis["verified"]}/{aegis["endpoints"]} uç noktada tedarik zinciri kilidi (aegis.lock/1) doğrulandı: %{aegis["pct"]}. Doğrulanmayan uç noktalar kilit sunmamış veya kilidi bozulmuştur.</p>
{_chain_section(summary)}<h2>Bütünlük mührü</h2>
<p class="seal">SHA-256 {_esc(seal)}</p>
<p class="small">Mühür, bu sayfanın üretildiği özet verinin SHA-256 değeridir; aynı veri tabanından aynı mühür çıkar. Oluşturma: {_esc(stamp)}. Uyum eşlemesi hukuki görüş değildir.</p>
</main>
</body>
</html>
"""
    return page, seal


def build(db_path: Path | str, out_path: Path | str, generated_at: datetime | None = None) -> tuple[Path, str, dict]:
    summary = FleetStore(db_path).summary()               # v3.9: includes the hash-chain status, hence the seal covers it
    page, seal = render(summary, generated_at)
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(page, encoding="utf-8", newline="\n")
    return out, seal, summary
