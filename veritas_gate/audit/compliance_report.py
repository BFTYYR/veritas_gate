"""Audit-evidence report (KVKK / GDPR / ISO-42001) built only from the ledger: counts, hashes and timings, never values."""
from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from typing import Any

from veritas_gate import __version__
from veritas_gate.audit.ledger import Ledger
from veritas_gate.mcp_guard.stdio_proxy import parse_mcp_provider

LLM_PROVIDERS = frozenset({"openai", "anthropic"})
MASKED_ACTIONS = frozenset({"REDACTED", "CLIPBOARD_MASKED", "FILE_MASKED"})

FRAMEWORK_MAPPING = (
    ("KVKK m.4", "Ölçülülük, veri minimizasyonu", "Hassas değerler yurt dışındaki modele gitmeden jetona çevrilir; kayıt defteri yalnız sayı tutar."),
    ("KVKK m.12", "Veri güvenliğine ilişkin yükümlülükler", "Yalnız 127.0.0.1 üzerinde çalışan geçit, SSRF koruması, SHA-256 zincirli değiştirilemez-kanıt defteri."),
    ("GDPR md.5(1)(c)", "Data minimisation", "Dışarı çıkan istekte kişisel veri yerine rastgele oturum jetonu bulunur."),
    ("GDPR md.25", "Data protection by design and by default", "Varsayılan mod REDACT_FORWARD; yüksek riskte BLOCK_ON_LEAK ile istek hiç çıkmaz."),
    ("GDPR md.30", "Records of processing activities", "Her LLM isteği ve MCP aracı çağrısı zaman damgalı, zincirli defter satırıdır."),
    ("GDPR md.32", "Security of processing", "Zincir bütünlüğü doğrulanır; müdahale TAMPER_DETECTED olarak görünür."),
    ("ISO/IEC 42001 7.5", "Documented information", "Bu rapor ve defter, yapay zekâ kullanımının belgelenmiş bilgisidir."),
    ("ISO/IEC 42001 8", "Operation (operational planning and control)", "Politika modları ve ajan bazlı kurallar işletim kontrolü olarak uygulanır."),
    ("ISO/IEC 42001 9.1", "Monitoring, measurement, analysis and evaluation", "Engellenen/maskelenen varlık sayıları ve p50/p95 gecikme ölçülür."),
    ("ISO/IEC 42001 Annex A.7", "Data for AI systems", "Modele giden veri sınıflandırılır ve minimize edilir; MCP araç çıktısında komut enjeksiyonu taranır."),
)
DISCLAIMER = "Eşleme bilgilendirme amaçlıdır; hukuki görüş veya sertifikasyon değildir. Hukuk danışmanınızla teyit edin."
PRIVACY_NOTE = (
    "The ledger stores only timestamps, session identifiers, provider names, policy modes, per-kind entity counts and "
    "SHA-256 chain hashes. It contains no personal data and no secrets (KVKK / GDPR data minimisation). Keep head_hash "
    "outside this machine to detect removal of the newest entries."
)


def percentile(values: list[float], p: float) -> float | None:
    """Nearest-rank percentile; None for no samples."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, -(-int(p * len(ordered)) // 100)) if p < 100 else len(ordered)
    return round(ordered[min(rank, len(ordered)) - 1], 3)


def aggregate(rows: list[dict]) -> dict[str, Any]:
    categories: dict[str, dict[str, int]] = {}
    totals = {"llm_requests": 0, "mcp_calls": 0, "mcp_blocked": 0, "idpi_detected": 0, "idpi_blocked": 0, "blocked": 0,
              "tool_poisoning": 0, "rug_pulls": 0, "exfil_beacons": 0}
    servers: dict[str, int] = {}
    for row in rows:
        counts = json.loads(row["entity_counts_json"])
        action, provider = row["action"], row["provider"]
        mcp = parse_mcp_provider(provider)
        if provider in LLM_PROVIDERS:
            totals["llm_requests"] += 1
        if mcp is not None:
            if mcp[2] == "c2s":
                totals["mcp_calls"] += 1
                servers[mcp[0]] = servers.get(mcp[0], 0) + 1
            totals["mcp_blocked"] += action == "BLOCKED"
        totals["blocked"] += action == "BLOCKED"
        totals["tool_poisoning"] += action == "TOOL_POISONING"
        totals["rug_pulls"] += action == "MCP_RUG_PULL_DETECTED"
        totals["exfil_beacons"] += counts.pop("EXFIL", 0)
        idpi = counts.pop("IDPI", 0)
        totals["idpi_detected"] += idpi
        totals["idpi_blocked"] += idpi if action == "BLOCKED" else 0
        bucket = "blocked" if action == "BLOCKED" else "masked" if action in MASKED_ACTIONS else "observed"
        for kind, n in counts.items():
            categories.setdefault(kind, {"blocked": 0, "masked": 0, "observed": 0})[bucket] += n
    return {"totals": totals, "categories": dict(sorted(categories.items())), "mcp_servers": dict(sorted(servers.items()))}


def build_report(ledger: Ledger, *, latency: dict | None = None) -> dict[str, Any]:
    rows = ledger.rows()
    chain = ledger.verify_chain()
    return {
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": f"veritas-gate {__version__}",
        "period": {"from": rows[0]["ts"] if rows else None, "to": rows[-1]["ts"] if rows else None, "entries": len(rows)},
        "chain": {"status": chain.status, "verdict": "VERIFIED" if chain.ok else "TAMPER_DETECTED", "entries": chain.entries,
                  "head_hash": chain.head_hash, "reason": chain.reason, "first_bad_seq": chain.first_bad_seq},
        "summary": ledger.summary(),
        "audit": aggregate(rows),
        "latency_ms": latency or {"p50": None, "p95": None, "samples": 0},
        "framework_mapping": [{"article": a, "topic": t, "control": c} for a, t, c in FRAMEWORK_MAPPING],
        "data_protection_note": PRIVACY_NOTE,
        "disclaimer": DISCLAIMER,
    }


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"


def _e(value: object) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def render_html(report: dict) -> str:
    """Print-ready A4 page. Self-contained: no script, no font, no remote resource; every value is escaped."""
    audit, chain, lat, period = report["audit"], report["chain"], report["latency_ms"], report["period"]
    totals = audit["totals"]
    ok = chain["verdict"] == "VERIFIED"
    cat_rows = "".join(
        f"<tr><th scope=\"row\">{_e(kind)}</th><td>{v['blocked']}</td><td>{v['masked']}</td><td>{v['observed']}</td></tr>" for kind, v in audit["categories"].items()
    ) or '<tr><td colspan="4">Kayıtlı varlık yok</td></tr>'
    map_rows = "".join(f"<tr><th scope=\"row\">{_e(m['article'])}</th><td>{_e(m['topic'])}</td><td>{_e(m['control'])}</td></tr>" for m in report["framework_mapping"])
    srv_rows = "".join(f"<tr><th scope=\"row\">{_e(name)}</th><td>{n}</td></tr>" for name, n in audit["mcp_servers"].items()) or '<tr><td colspan="2">MCP çağrısı yok</td></tr>'
    p50 = "ölçülmedi" if lat.get("p50") is None else f"{lat['p50']} ms"
    p95 = "ölçülmedi" if lat.get("p95") is None else f"{lat['p95']} ms"
    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>VERITAS-GATE Denetim Kanıtı Raporu</title>
<style>
@page {{ size: A4; margin: 16mm; }}
* {{ box-sizing: border-box; }}
body {{ margin: 0; padding: 24px; font: 14px/1.5 system-ui, "Segoe UI", sans-serif; color: #111827; background: #fff; font-variant-numeric: tabular-nums; }}
main {{ max-width: 780px; margin: 0 auto; }}
h1 {{ margin: 0 0 4px; font-size: 22px; }} h2 {{ margin: 24px 0 8px; font-size: 15px; text-transform: uppercase; letter-spacing: .06em; color: #374151; }}
.meta {{ margin: 0 0 12px; color: #4b5563; }}
.verdict {{ display: inline-block; padding: 6px 12px; border: 2px solid; border-radius: 6px; font-weight: 700; }}
.verdict.ok {{ color: #166534; border-color: #166534; }} .verdict.bad {{ color: #991b1b; border-color: #991b1b; }}
table {{ width: 100%; border-collapse: collapse; margin: 4px 0; }} th, td {{ padding: 6px 8px; border: 1px solid #d1d5db; text-align: left; vertical-align: top; }}
thead th {{ background: #f3f4f6; }} .num td, .num th + td {{ text-align: right; }}
code {{ font: 12px ui-monospace, Consolas, monospace; word-break: break-all; }} .note {{ font-size: 12px; color: #4b5563; }}
@media print {{ body {{ padding: 0; }} h2 {{ break-after: avoid; }} table {{ break-inside: avoid; }} }}
</style>
</head>
<body>
<main>
<h1>VERITAS-GATE Denetim Kanıtı Raporu</h1>
<p class="meta">{_e(report['tool'])} · oluşturma {_e(report['generated_at'])} · dönem {_e(period['from'] or '-')} → {_e(period['to'] or '-')}</p>
<p class="verdict {'ok' if ok else 'bad'}">Zincir: {_e(chain['verdict'])}</p>
<p class="note">{_e(chain['entries'])} kayıt · son blok özeti <code>{_e(chain['head_hash'])}</code>{'' if ok else ' · ' + _e(chain['reason'])}</p>

<h2>Özet</h2>
<table class="num"><tbody>
<tr><th scope="row">Denetlenen LLM isteği</th><td>{totals['llm_requests']}</td></tr>
<tr><th scope="row">MCP araç çağrısı</th><td>{totals['mcp_calls']}</td></tr>
<tr><th scope="row">Engellenen işlem (toplam / MCP)</th><td>{totals['blocked']} / {totals['mcp_blocked']}</td></tr>
<tr><th scope="row">Komut enjeksiyonu (IDPI) tespit / engel</th><td>{totals['idpi_detected']} / {totals['idpi_blocked']}</td></tr>
<tr><th scope="row">Satır-içi gecikme p50 / p95</th><td>{_e(p50)} / {_e(p95)}</td></tr>
</tbody></table>

<h2>Varlık kategorisine göre</h2>
<table class="num"><thead><tr><th>Kategori</th><th>Engellenen</th><th>Maskelenen</th><th>Yalnız izlenen</th></tr></thead><tbody>{cat_rows}</tbody></table>

<h2>MCP sunucuları</h2>
<table class="num"><thead><tr><th>Sunucu</th><th>Çağrı</th></tr></thead><tbody>{srv_rows}</tbody></table>

<h2>KVKK / GDPR / ISO-42001 eşleme</h2>
<table><thead><tr><th>Madde</th><th>Konu</th><th>VERITAS-GATE kontrolü</th></tr></thead><tbody>{map_rows}</tbody></table>
<p class="note">{_e(report['disclaimer'])}</p>
<p class="note">{_e(report['data_protection_note'])}</p>
</main>
</body>
</html>
"""
