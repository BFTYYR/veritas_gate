# VERITAS-GATE

Local DLP and firewall for LLM and MCP traffic on Windows. Nothing sensitive leaves the machine: prompts and tool
calls are tokenized before they go upstream, answers are restored on the way back, MCP tool output is screened for
prompt injection, and every decision is written to a tamper-evident ledger that holds counts only.

Python 3.12, standard library only at runtime. No telemetry, no CDN, no remote code.

## What it does

| Module | Path | Job |
|---|---|---|
| Engine | `veritas_gate/engine` | TR phones (7 formats), IBAN (mod-97), TCKN (mod-11), cards (Luhn), e-mail, API keys (`sk-`, `ghp_`, `AIza`, `AKIA`, Bearer, PEM), JWT, plus company terms. Dates, versions, amounts and plain numbers are never touched. Reversible tokens `«VG:IBAN:01»` or format-preserving synthetic values. JSON hidden inside strings (OpenAI `tool_calls[].function.arguments`) is tokenized structurally and stays valid JSON. |
| Proxy | `veritas_gate/proxy` | `127.0.0.1:8787`. OpenAI chat/responses and Anthropic messages, including `tool_calls`, `tool_use` and `tool_result`; JSON and live SSE with chunk-safe restore; tool-call arguments restored in a stream are JSON-escaped, so a PEM block or a value with quotes still reassembles into valid JSON. Markdown/HTML image and link beacons in model output (`![x](https://host/p.png?d=<secret>)`) are neutralised to `[VERITAS_EXFIL_BEACON_BLOCKED]` (cut in `BLOCK_ON_LEAK`). SSRF guard. Measured p50/p95 inline latency. `fail_closed` (default): a screening or ledger failure returns HTTP 503 and nothing leaves. |
| MCP guard | `veritas_gate/mcp_guard` | `mcp-wrap` puts any stdio MCP server behind the gate (NDJSON and `Content-Length` framing, batches). Arguments are tokenized or blocked with `-32001 VERITAS_POLICY_BLOCKED` (the server gets 0 bytes); results are scanned for indirect prompt injection and leaked secrets. `tools/list` is screened for tool poisoning (hidden instructions, `<IMPORTANT>`, secret-path reads, base64 commands) and every tool definition is pinned by SHA-256: a silent change in the same session is a rug pull and the tool is blocked. Launchers are limited to `npx uvx python python3 node docker deno`; shells are refused (CVE-2026-30623) unless `--allow-binary <name>` or `allowed_binaries` in the policy says otherwise. |
| Policy | `veritas_gate/policy` | `veritas_policy.json`: exact secret terms (case-insensitive), custom regexes (ReDoS-screened), per-agent modes through the `X-Veritas-Agent` header, `allowed_upstream_hosts` (shadow-AI allow-list: other providers get HTTP 403 `VERITAS_PROVIDER_DENIED`) and integer `agent_quotas` per fixed clock hour (HTTP 429 `VERITAS_QUOTA_EXCEEDED`). |
| Airlock | `veritas_gate/airlock` | Masks sensitive clipboard text, keeps it out of Windows clipboard history, restores tokens when an answer is copied back. `file_airlock` masks `.txt .md .log .csv .json .xml .docx .xlsx` with the structure intact (see below). |
| Ledger | `veritas_gate/audit` | SQLite WAL, SHA-256 hash chain. Any edit or deletion in the middle is `TAMPER_DETECTED`. Raw values are never stored. `compliance_report` renders the KVKK / GDPR / ISO-42001 evidence report. |
| Cockpit | `veritas_gate/web` | Dark page at `http://127.0.0.1:8787/`: live health, p50/p95, MCP and injection counters, mode switch, mask/restore lab, chain verification, one-click audit report, "30 saniyede bağla" panel, file airlock card (drop a file, download the masked copy), SIEM and threat card (poisoning / rug-pull / beacon counters, OCSF and CEF download, provider allow-list summary). |
| SIEM | `veritas_gate/audit/siem_exporter.py` | Ledger as OCSF 1.9.0 Detection Finding (JSON Lines) or ArcSight CEF. Counts and hashes only, so the export holds no personal data. |
| Bench | `veritas_gate/bench` | `bench --requests 500 --json`: offline tokenizer + detokenizer + ledger latency (p50/p95/p99) and requests per second on a seeded TR/EN corpus. |

## Modes

- `REDACT_FORWARD` (default): tokenize, forward, restore the answer.
- `AUDIT_ONLY`: forward unchanged, record counts only.
- `BLOCK_ON_LEAK`: a high-risk value (key, JWT, PEM, card, IBAN, TCKN, company term) returns HTTP 403 and nothing is sent upstream.

## Connect in 30 seconds

```powershell
python -m veritas_gate serve --policy veritas_policy.json
python -m veritas_gate config-snippets --target all
```

`config-snippets` prints ready-to-paste settings, for example `ANTHROPIC_BASE_URL=http://127.0.0.1:8787`,
`OPENAI_BASE_URL=http://127.0.0.1:8787/v1` and an `mcp.json` that wraps a server:

```powershell
python -m veritas_gate mcp-wrap --server-name files --mode BLOCK_ON_LEAK -- npx -y @modelcontextprotocol/server-filesystem .
```

Keep your own provider key in the client; it is passed through to the provider unchanged. Set `--token` (or
`VERITAS_GATE_TOKEN`) to require `X-VeritasGate-Token`; open the cockpit with `#token=...`.

Double-click `launch_veritas_gate.pyw` (or run it with `pythonw`) to start the gate without a console window.
A second start only opens the cockpit of the running instance.

## Policy file

```json
{
  "exact_terms": ["Operation Falcon"],
  "custom_patterns": [{"name": "ticket", "pattern": "VG-\\d{5}"}],
  "agents": {"support-bot": "BLOCK_ON_LEAK", "dev-agent": "REDACT_FORWARD"},
  "allowed_binaries": ["bash"],
  "allowed_upstream_hosts": ["api.openai.com", "api.anthropic.com"],
  "agent_quotas": {"support-bot": {"max_requests_per_hour": 120, "max_payload_bytes": 200000}, "*": {"max_requests_per_hour": 600}}
}
```

Patterns with nested or alternated repeats, back-references, empty matches or more than 12 quantifiers are rejected at load.

## File airlock

```powershell
python -m veritas_gate sanitize-file contract.docx --out contract.masked.docx
python -m veritas_gate unmask-file answer.docx --out answer.restored.docx --session <session_id>
```

HTTP: `POST /api/sanitize-file` with `{"filename": "a.xlsx", "content_base64": "...", "session_id": optional}` returns the masked file as base64, `entity_counts` and a `session_id`; `POST /api/unmask-file` restores it (the vault lives in proxy memory). Only text inside strings and text nodes is replaced, so JSON, CSV, XML and OOXML stay valid. Caps: 5 MB input, 10 MB unzipped, 200 zip entries; `../` or absolute zip paths, and any `DOCTYPE`/`ENTITY` (XXE) are rejected with a stable code (`ZIP_BOMB_REJECTED`, `PATH_TRAVERSAL_REJECTED`, `XXE_REJECTED`). Every operation is one ledger row (kind and counts, never a value or a file name).

Word values that Word split over several runs (`<w:r>`) are found on the whole paragraph text and masked into the first affected run; the formatting and the other runs stay as they were. Excel cells that hold a number are rewritten only when the number is a valid TCKN, a Luhn-valid card number or a Turkish mobile number (they become inline strings holding a token; `unmask-file` turns them back into numeric cells). Prices, quantities and years are never touched.

### Encrypted restore vault

The CLI keeps the restore vault in `~/.veritas_gate/vaults/<session>.json` (override with `--vault-dir`). The file never holds a real value in plain text: it contains only `scheme`, `session_id`, `created_at`, `expires_at`, `ciphertext_b64` and `mac_hex`.

| `--scheme` | Key | Notes |
| --- | --- | --- |
| `win-dpapi-v1` (default on Windows) | Windows DPAPI, bound to your Windows user | The vault metadata is the DPAPI entropy, so a changed session id or date fails to decrypt. |
| `pbkdf2-hmac-v1` | Password in the environment variable `VERITAS_VAULT_PASSWORD` | PBKDF2-HMAC-SHA256, 200 000 rounds, random 16-byte salt and nonce, SHA-256 counter-mode stream, Encrypt-then-MAC checked with `hmac.compare_digest`. |

`--ttl-hours N` sets the lifetime (default 24). An expired vault is refused with `VAULT_EXPIRED` and deleted; any modification, a wrong password or another Windows user gives `VAULT_TAMPERED`. `unmask-file` deletes the vault unless you pass `--keep-vault`. `python -m veritas_gate vault-purge` removes every vault file, `--expired-only` only the expired ones.

## v3.2: active clipboard watchdog and one-command setup

```powershell
python -m veritas_gate clipboard-watch --mode auto-mask      # or: audit | alert   (--interval-ms 400, --once)
python -m veritas_gate setup-env                              # dry run: shows the plan, writes nothing
python -m veritas_gate setup-env --apply                      # backs up, then sets the two variables (current user, no admin)
python -m veritas_gate setup-env --revert                     # restores the backed-up values exactly
```

- `clipboard-watch` polls the clipboard. `AUTO_MASK` replaces sensitive text with `«VG:...»` tokens and writes the real values to an
  encrypted session vault (DPAPI on Windows); `AUDIT_ONLY` records counts in the ledger and leaves the clipboard alone; `ALERT_ONLY`
  only lists the event. Its own output is never processed again (SHA-256 of what it last saw and wrote), and the 50-event ring and the
  ledger hold types and counts only. The cockpit has the same switch (Kapalı / Denetim / Otomatik Maske).
- `setup-env` touches exactly `OPENAI_BASE_URL` and `ANTHROPIC_BASE_URL` under `HKCU\Environment`. No API key is read, written or backed
  up. The backup is `~/.veritas_gate/env_backup.json` (`--backup-path` to move it); a variable that did not exist is deleted on revert.
  If one of the two changed after the backup was taken, `--apply` refuses until you `--revert`.
- `python -m tools.build_site` also writes `dist/site/ciso-brief.html`, a one-page A4 security brief for a CISO (latency is measured at
  build time; the page prints on one sheet; no script, no CDN).
- Watchdog limit: it polls (default 400 ms), so a paste within that window can still carry the raw text. For a hard guarantee use the proxy.

## v3.3: passive Shadow-AI audit, A4 risk report, format-preserving tokens

```powershell
python -m veritas_gate serve --mode audit-only                       # nobody is blocked; counts go to ~/.veritas_gate/audit_ledger.db (--audit-db to move it)
python -m veritas_gate audit-report --out shadow_ai_risk_report.html  # last 7 days (--days N, --db PATH); prints the SHA-256 seal as JSON
python -m veritas_gate serve --redaction-mode fpe                    # fake values with the real shape instead of «VG:...» tokens (mask is the default)
python -m veritas_gate serve --mode enforce                          # BLOCK_ON_LEAK: a high-risk secret or identifier stops the request
```

- `--mode audit-only` is the existing `AUDIT_ONLY` policy plus a second, separate database. Every request is forwarded untouched and the
  body is only queued; one writer thread scans it and stores, per entity type and value: UTC time, app name (`X-Veritas-Agent`, else the
  `User-Agent` product), target host, entity type, count, an 8-hex fingerprint and a severity. The fingerprint is an HMAC under a random
  salt that stays in RAM, so it separates "the same IBAN twice" inside one run but can never be searched for or reversed. No raw value is
  written, which the tests check byte for byte on the database and its WAL. A full queue drops the observation instead of slowing the request.
- `audit-report` renders an A4 HTML page from that database: summary, data-class table, per-app risk matrix, KVKK / GDPR family counts, a
  three-step migration plan (audit-only, fpe, enforce) and a SHA-256 seal of the summary it was built from. No script, no CDN, no inline
  style. The exposure score is an integer 0–100 (weights critical 10, high 6, medium 3, low 1; `100 * w / (w + 150)`). The KVKK / GDPR
  breakdown counts data families; it is not a legal classification. The cockpit card "Pasif Denetim & FPE Durumu" shows the same counts.
- `fpe` mode (`veritas_gate/engine/fpe_bridge.py`, standard library only): a keyed Feistel permutation (HMAC-SHA256 rounds) per session.
  TR IBAN and TCKN come back as valid-checksum values of the same shape, e-mail as `anon_<12 hex>@redacted.local`, phone keeps layout and
  its first two digits. The same value always gets the same fake value within a session, the real value is restored in memory, and the
  mapping is gone when the session ends. Cards, API keys, JWTs, PEM blocks and non-TR IBANs keep the earlier random same-shape value.
  Amounts and structured reference codes are supported by `FpeSession.protect("AMOUNT" | "REF", value)`; since v3.4 built-in detectors
  find them (see below).
- Corporate contract and source-code classes can still be added through `CUSTOM` rules in `veritas_policy.json`; v3.4 also ships built-in detectors.

## v3.4: four built-in enterprise detectors

`SOURCE_CODE`, `CONTRACT_CLAUSE`, `AMOUNT` and `REF` (`veritas_gate/engine/enterprise.py`, standard library only, pre-compiled, bounded
quantifiers, linear time). They run in the LLM proxy and in `--mode audit-only`; the MCP guard, clipboard and file CLI keep their v3.3 behaviour.

- `SOURCE_CODE`: a fenced block of three or more lines, a multi-line run of code lines (Python, JS, Java, C, SQL, Dockerfile, YAML secret
  keys) or one line with two strong code signals. A normal sentence never matches.
- `CONTRACT_CLAUSE`: a paragraph with signals from at least two different groups (NDA / confidentiality, parties, clause number, penalty,
  tax id, trade registry, agreement framing), Turkish or English, any letter case.
- `AMOUNT`: `125.000,00 TL`, `₺85.400`, `$49,500`, `EUR 18.400`, `USD 12,000.50`. `REF`: `FTR-2026-004812`, `GIB2026000012345`, `SZL-2026-091`.
- Blocks are cut around a secret or identity number they contain; the secret is detected on its own. A block gets a short `«VG:KIND:nn»`
  token in every redaction mode and is restored byte for byte, also while streaming.
- `AMOUNT` and `REF` are always counted by the audit. They are rewritten only with `--redaction-mode fpe` (same shape, same currency mark,
  restored exactly); in mask mode they are left as typed.
- `--mode enforce` blocks `SOURCE_CODE` and `CONTRACT_CLAUSE`; amounts and references never block.
- The audit database, its WAL and the A4 report hold counts, labels and 8-hex fingerprints only. Cockpit and report show the four new classes.
- Portable bundle: `python packaging/build_windows_bundle.py --out artifacts/release/veritas_gate_v3.4_portable.zip` (writes `.sha256` next to it).

## v3.5: sector profiles, AEGIS lock status, exact FPE inverse

```powershell
python -m veritas_gate serve --profile legal-nda
python -m veritas_gate audit-report --profile finance-kvkk --aegis-lock aegis.lock.json --out rapor.html
```

| Profile | Detectors on | Stops a request (enforce) | Default mode / redaction |
|---|---|---|---|
| `default` | all 12 built-in, v3.4 behaviour unchanged | the v3.4 set | as before |
| `agency-code` | `SOURCE_CODE`, `REF`, `PEM`, `JWT`, `APIKEY`, `IBAN`, `CARD`, `TCKN`, `EMAIL`, `PHONE` | secrets, `IBAN`, `CARD`, `TCKN` | enforce, fpe |
| `legal-nda` | `CONTRACT_CLAUSE`, `TCKN`, `IBAN`, `AMOUNT`, `REF` | `CONTRACT_CLAUSE`, `TCKN`, `IBAN` | enforce, fpe |
| `finance-kvkk` | `TCKN`, `IBAN`, `CARD`, `AMOUNT`, `REF` | `TCKN`, `IBAN`, `CARD` | audit-only, fpe; hand `.docx` / `.xlsx` over through the file airlock |
| `strict-all` | every built-in detector | anything detected | enforce, fpe |

- An explicit `--mode` or `--redaction-mode` always beats the profile. Company `CUSTOM` rules stay on under every profile.
- An unknown profile name exits with code `3` and the list of valid names, with no traceback.
- `--aegis-lock <file>` reads an `aegis.lock.json` read-only (standard library only, no import of the AEGIS tool), recomputes its SHA-256
  seal and shows `VERIFIED`, `TAMPERED` or `NOT_CONFIGURED` with file and capability counts in the cockpit and as a
  "Supply-Chain Lock Status" row on the A4 report. No lock configured is quiet; a bad seal is a red alarm. File names never leave the reader.
  The row is not part of the report's integrity seal.
- FPE fix: `format_preserving` is now a pure keyed permutation per (key, tweak), so `restore_digits` inverts it exactly. v3.4 skipped
  candidates that shared a 6-digit run with the original and then decoded about 0.06 % of IBANs and 0.1 % of phones to another value.
  The "no shared run" rule now lives in the session layer, which stores the tweak. A 10,000-random-key test covers IBAN, TCKN and phone.
- Portable bundle: `python packaging/build_windows_bundle.py --out artifacts/release/veritas_gate_v3.5_portable.zip`.

## 15 Saniyede Windows Pilot Kurulumu (`install_audit_pilot.bat` + `launch_veritas_gate.pyw`)

Yönetici hakkı yok, ağ erişimi yok; yalnız bu kullanıcı için `%LOCALAPPDATA%\VeritasGate` altına kurulur.

1. `install_audit_pilot.bat` çift tıklanır. Önce ne yapılacağını gösterir (kuru çalıştırma, hiçbir şey yazılmaz), sonra `y` ile onay istenir.
2. Kurulumdan sonra `%LOCALAPPDATA%\VeritasGate\app\launch_veritas_gate.pyw` açılır: durum rozeti (RUNNING / STOPPED / ERROR), Start / Stop, Mod ve Profil seçimi, **Open Cockpit** ve **Generate 7-day A4 Report**.
3. Proxy yalnız `127.0.0.1` üzerinde dinler. Varsayılan mod `audit-only`: hiçbir şey engellenmez veya değiştirilmez, sadece sayılar ve parmak izleri `data\audit_ledger.db` içine yazılır.
4. "Generate 7-day A4 Report" tek tıkla SHA-256 mühürlü, ham veri içermeyen `veritas_shadow_risk_report.html` üretir.

```powershell
python -B -m veritas_gate install                      # kuru çalıştırma (varsayılan): planı yazar, 0 yazma
python -B -m veritas_gate install --apply --profile finance-kvkk --redaction-mode fpe --port 8787 --autostart
python -B -m veritas_gate uninstall                    # kuru çalıştırma
python -B -m veritas_gate uninstall --apply            # program dosyaları ve kendi HKCU Run değeri silinir; audit_ledger.db KALIR
python -B -m veritas_gate uninstall --apply --purge-data   # ledger ve raporlar da silinir (geri alınamaz)
```

`config.json` yalnız mod, profil, redaksiyon biçimi ve port tutar; API anahtarı veya sır saklanmaz. `--autostart` isteğe bağlıdır ve yalnız `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\VeritasGate` değerini yazar. `launch_veritas_gate.pyw --proxy` eski davranışı (pencere olmadan proxy + cockpit) korur.

## v3.9.2

- **Derin sertleştirme ve uyum mührü:** Proxy `Host`/`Origin`/metot/gövde CSRF korumaları, `iat` clock-skew ve çoklu PEM anahtar rotasyonu, Creem.io/CWS uyumlu `privacy.html`, `terms.html`, `refund.html` sayfaları, isteğe bağlı `--base-url` / `SITE_BASE_URL` kanonik/OG desteği ve `release_preflight` yasal sayfa kontrolü eklendi (`OCSF 1.9.0` korundu).

### v3.9.1

- **Yayın paketleme ve sürüm hizalama:** Paket/site/belge sürümü `3.9.1` olarak hizalandı (`OCSF 1.9.0` korundu), gömülü çevrimdışı ECDSA P-256 genel anahtarı `release_preflight --strict-keys` ile doğrulandı, `detectors.py` kart pencereleme iyileştirmesi ve CI/demo/launch kiti eklendi.

### v3.9.0

- **5 MB yükleme kanıtı:** gerçek `web/app.js` base64 yordamı Chromium'da 5 MiB'lik ikili + UTF-8 yük üzerinde Python'la bayt bayt eşleşir; 5 MB `.txt` kokpitten yüklenip maskelenir ve indirilir; ikili içerik temiz 415/422, 7 MiB üstü 413 verir.
- **Kurcalamaya açık kayıt zinciri:** `fleet.db` olayları `seq / prev_hash / entry_hash` ile zincirlenir (`SHA-256(önceki + olay)`). `verify-chain --db fleet.db [--json]` → `CHAIN_VALID` (çıkış 0, `count`, `tip_hash`) veya `CHAIN_TAMPERED` (çıkış 2, bozulan `seq`). Durum ve ucun ilk 16 hanesi mühürlü A4 filo raporundadır. v3.8 veri tabanları ilk açılışta geriye dönük uyumlu biçimde zincire alınır; kuyruktan silme yalnız `--anchor` ile görülür.
- **MCP sunucusu:** `mcp-serve [--db] [--root]` stdio üzerinde satır ayrımlı JSON-RPC 2.0 konuşur (port açmaz). MCP `2026-07-28` (`server/discover`, durumsuz `tools/list` ve `tools/call`, `resultType: "complete"`) ve eski `2025-11-25` (`initialize`, `notifications/initialized`). Üç salt okunur araç: `veritas_scan_text`, `veritas_verify_aegis_sig`, `veritas_chain_status`.
- **Pilot paketi:** `pilot-kit --company "<Ad>" --out-dir <klasör> [--json]` 0-CDN, 0-script, 0-style-özniteliği, SHA-256 mühürlü 7 günlük pasif Shadow-AI pilot paketini yazar (`pilot_overview_a4.html`, `it_quickstart.md`, `pilot_manifest.json`).

### v3.8.3

- **Satış sayfası dokunma hedefleri:** `site/styles.css` logo ve gezinme bağlantılarına en az 44x44 px dokunma alanı verir (390/768/1440 px'te taşma yok). Canlı Chromium denetimi: 84 → 100, 44 px altı hedef 4 → 0.
- **Kokpitte `fromCharCode.apply` yok:** `web/app.js` dosya baytlarını düz `for` döngüsüyle base64'e çevirir (AEGIS HIGH bulgusu kapandı).
- **Kendi kapımızdan geçiyoruz:** `.aegis-allow.json` (`aegis.allow/1`) yalnız doğrulanmış, tasarım gereği 7 kritik bulguyu dosya SHA-256'sına bağlı ve gerekçeli olarak susturur; dosya bir bayt değişirse bastırma reddedilir. Tarama: `aegis scan . --allowlist .aegis-allow.json` → ALLOW.

### v3.8.2

- **Rapor saati deterministik:** `VeritasLauncherController.generate_report(out_dir, days, now=None)` raporun pencere anını dışarıdan sabitleyebilir (varsayılan: duvar saati). Mühür, `since`/`until` saniye alanlarını da kapsadığından önceki test raporu üretip özeti bir saniye sonra yeniden hesaplayınca saniye sınırında ara sıra düşüyordu; test artık tek bir `now` ile hem raporu hem beklenen mührü üretir (mühür doğrulaması aynen duruyor).
- **`aegis.lock.sig/1` gerçek AEGIS biçimine hizalandı:** canlı `aegis sign-lock` (aegis_detonator 1.6.1) çıktısı v3.8.1 doğrulayıcısı tarafından reddediliyordu. Gerçek belge `{alg: ES256, kid, lock_schema, schema, seal, signature}`; imzalanan ileti `b"aegis.lock.sig/1\n"` + `{kid, lock_schema, schema, seal}` kanonik JSON'unun SHA-256'sıdır; `kid` serbest etikettir (`[A-Za-z0-9._-]{1,64}`), anahtar bağı doğrulayıcıya verilen public.pem'dir. Durum anlamları değişmedi.

### v3.8.1

- **Kolektörde yerel TLS:** `collector-serve ... --tls-cert <pem> --tls-key <pem>` HTTPS sunar (`PROTOCOL_TLS_SERVER`, en az TLS 1.2; el sıkışma işleyici iş parçacığında yapılır). Eksik, bozuk veya birbirine uymayan sertifika/anahtar: çıkış 2, izsüz tek satır, veritabanına dokunulmaz. İstemci tarafı: `serve --collector-url https://... --collector-ca <ca.pem>` yalnız o CA'ya güvenir (uymayan veya kendinden imzalı sertifika temiz biçimde reddedilir; proxy yavaşlamaz, `collector_dropped` artar). Düz HTTP geriye dönük uyumlu kalır; `--collector-ca` yalnız `https://` ile kabul edilir.
- **Ayrık P-256 `aegis.lock.sig/1`:** `audit-report` ve `serve` için `--aegis-sig <dosya> --aegis-pub-key <public.pem>`. İmza, `{kid, schema, seal}` kanonik JSON'unun SHA-256'sı üzerinde 64 bayt `r||s` (base64url); doğrulama mevcut saf-stdlib P-256 ile yapılır. Durumlar: `VERIFIED_SIGNED` (geçerli kilit + geçerli imza), `VERIFIED` (imza/anahtar verilmedi; v3.8.0 davranışı), `TAMPERED` (bozuk kilit; anahtar var imza yok; sahte, çevrilmiş, başka anahtarla atılmış veya yeniden mühürlenmiş kilide ait imza). İmzalı durum ve imzalayan `kid` A4 raporunun bütünlük mührüne girer. Filo raporunda `VERIFIED_SIGNED` uç noktalar doğrulanmış sayılır.

### v3.8.0

- **Tk'siz web kokpiti:** `python -B -m veritas_gate web-panel [--port N] [--data-dir data] [--no-browser] [--seconds N]` başsız proxy'yi `127.0.0.1` üzerinde başlatır, `/api/health` sağlıklı olana kadar bekler ve tarayıcıda kokpiti açar. Sıfır-Python paketindeki `Open_Control_Panel.bat` artık bunu çalıştırır (v3.7.1'deki `pythonw` + Tk hatası kapandı).
- **Kokpitte yönetim:** `POST /api/cockpit/config` (mod `audit-only|enforce`, 5 profil, `mask|fpe`) doğrular, anında uygular ve `config.json` dosyasına atomik yazar; `GET /api/cockpit/export-siem?format=cef|jsonl` ve `GET /api/cockpit/support-bundle` 0-PII dosya indirir. Yabancı `Origin` veya `Host` her yolda `403`, yapılandırılmış yerel jeton sabit zamanlı karşılaştırılır (`401`).
- **Filo kolektörü:** `collector-serve --host 127.0.0.1 --port 8899 --db fleet.db --token-env VERITAS_COLLECTOR_TOKEN`. `POST /v1/ingest` için `Authorization: Bearer` + `X-Veritas-Signature: sha256=<HMAC>` (yanlış `401`, 5 hata/dk sonra `429`); dar alan listesi dışında alan veya ham TCKN/IBAN/kart/e-posta/anahtar `400 RAW_PII_REJECTED` (0 satır yazılır); SQLite WAL, yeniden gönderim yinelenmez. HTTP düzdür: HTTPS ters vekil veya VPN arkasında çalıştırın.
- **Uç nokta göndericisi:** yalnız `serve --collector-url <url> [--collector-token-env ...] [--endpoint-id ...] [--department ...]` verilirse çalışır; varsayılan kapalıdır ve ağ isteği yoktur. Ayrı iş parçacığında gönderir, kolektör kapalıysa proxy'yi yavaşlatmaz; `collector_dropped` sayacı `/api/audit-status` içinde görünür.
- **Filo A4 raporu:** `fleet-report --db fleet.db --out fleet_a4.html`: aktif uç nokta, en riskli 3 departman ve uç nokta, veri sınıfı ve uygulama kırılımı, 0-100 tamsayı skor, AEGIS uyumu (n/m) ve SHA-256 mühür.
- **Site iletişim parametresi:** `python -B -m veritas_gate.tools.render_site --out-dir <klasör> --contact-email <adres>`; adres uydurulmaz, verilmezse sayfada e-posta yoktur.

### v3.7.1

- **Sıfır-Python müşteri paketi:** `python -B -m veritas_gate build-standalone --python-embed-dir <python-3.12.x-embed-amd64> --out veritas_gate_standalone.zip`. Satıcının önceden indirdiği Windows embeddable Python `python\` içine konur, `python3xx._pth` dosyasına `..\app` eklenir, temiz paket `app\` içine girer. Kökte CRLF sonlu `Start_VeritasGate_Pilot.bat`, `Open_Control_Panel.bat`, `Export_7Day_Risk_Report.bat` ve `SHA256_MANIFEST.txt` bulunur; yönetici hakkı, kurulum ve ağ gerekmez. Üretilen zip yeniden açılıp denetlenir; test, `.git`, anahtar, `.env`, veritabanı veya bytecode varsa dosya silinir ve çıkış 2 olur (`CLEAN=True` ölçülür). Kontrol paneli penceresi Tk ister; embeddable Python Tk içermediği için `Open_Control_Panel.bat` yalnız Tk'li bir Python ile çalışır, diğer iki dosya etkilenmez.
- **`embed_pubkey`:** `python -B -m veritas_gate.tools.embed_pubkey --pub-pem <depo-dışı public.pem> --kid <id> [--apply]`. Varsayılan kuru çalıştırmadır. Depo içi yol, özel anahtar içeren PEM, geçerli P-256 `PUBLIC KEY` olmayan veya eğri dışı nokta, kimliği anahtara uymayan `--kid`: çıkış 2, hiçbir şey yazılmaz. `--apply` `EMBEDDED_PUBLIC_KEYS` sabitini atomik günceller (aynı kid farklı anahtarla reddedilir).
- **`site/index.html`:** tek sayfalık, betiksiz, CDN'siz satış vitrini (`site/styles.css`); statik olarak herhangi bir sayfa barındırıcısına konabilir.

### v3.7.0

- **Çevrimdışı ticari lisans (`VG1.`):** `VG1.<payload>.<imza>`; ECDSA P-256 / SHA-256, saf standart kütüphane, sunucusuz. `python -B -m veritas_gate license verify <token|dosya>` ve `license status`. Komutlar varsayılan olarak lisans istemez (v3.6.1 davranışı aynıdır); `--require-license <dosya>` verilirse `serve`, `pack`, `audit-report`, `export-siem` lisansın planını denetler (`pilot` < `team` < `enterprise`) ve yetmezse çıkış kodu 2 verir.
- **Satıcı aracı:** `python -m veritas_gate.tools.fulfill_order keygen|issue`. Özel anahtar depo içine veya herhangi bir git çalışma ağacına yazılamaz ve okunamaz (reddedilir, çıkış 2). Satıcı genel anahtarı `license_pub.pem` olarak dağıtılır ya da `EMBEDDED_PUBLIC_KEYS` içine konur; depoda hiçbir anahtar yoktur.
- **`support-bundle --out destek.zip`:** sürüm, Python/OS özeti, yalnız mod/profil/port içeren `config.json`, `audit_meta` sayaçları, lisans durumu (geçerli mi, plan, bitiş; belirteç, kurum adı ve anahtar asla), `doctor` ve SHA-256 manifesti. Ham PII, API anahtarı ve defter satırı yoktur.
- **`doctor --json`:** sürüm, 0 harici bağımlılık, SQLite WAL, FPE kendi kendine sınama ve lisans durumu eklendi.
- Ticari akış: `docs/CUSTOMER_DEPLOYMENT_AND_PRICING.md`.

### v3.6.1

- `aegis.lock/1` düzeltmeleri: `graph.mcp_tools` artık sözleşmedeki gibi `{"<server>/<tool>": sha256}` sözlüğüdür (liste `TAMPERED`); kilit UTF-8 BOM ile de okunur. `aegis.lock/1` mührü anahtarsız bir SHA-256 bütünlük mührüdür: değişimi tespit eder, kaynağın kriptografik imzası değildir. Tek sürüm kaynağı `3.6.1`.

## v3.6 Final: `aegis.lock/1`, `pack`, SIEM CEF/ECS, regülasyon eşlemesi

- **`aegis.lock/1` birebir:** `audit/aegis_seal.py` artık dondurulmuş sözleşmeyi (`schema`, `tool_version`, `subject`, `files`, `graph`, `seal`) alan alan doğrular; `tool_version` pinlenmez (herhangi bir sürüm, mührün içinde doğrulanır). Bozuk, eksik veya 1 bayt değişmiş kilit `TAMPERED`, verilmemişse `NOT_CONFIGURED` olur; çıktıda yol veya traceback yoktur.
- **A4 mührü AEGIS'i kapsar:** kilit verildiğinde `status`, `locked_files`, `verdict`, `seal_short` rapor mührünün içine girer; HTML'deki AEGIS satırını elle değiştirmek mührü artık tutmaz. Kilit verilmezse mühür v3.4 ile aynıdır.
- **`pack`:** `python -m veritas_gate pack <klasör> --out pack.md [--map-out harita.html] [--max-tokens 16000] [--redaction-mode mask|fpe] [--strict]`. `.env*`, `secrets/`, `.git/`, `*.pem|key|p12`, `__pycache__/`, `node_modules/`, ikili ve 256 KB üstü dosyalar paketlenmez (sayaç: `skipped_sensitive`). Kalan metin proxy ile aynı dedektörlerle maskelenir. Bütçe daralınca küçük çekirdek dosyalar tam, kalan `.py` dosyaları yalnız `ast.parse` imza iskeleti olarak girer; paket SHA-256 mühürlüdür. `--strict`: maskeleme sonrası kaynaktan tek bir ham değer kalırsa veya yasaklı yol açıkça hedeflenirse `exit 2` ve **0 bayt** yazılır. `fpe` kipinde sahte değerler her koşuda farklıdır (anahtar oturuma özeldir); `mask` kipi birebir tekrarlanır.
- **Kanıt haritası (`--map-out`):** gerçek import ve çağrı ilişkileri `ast.parse` ile çıkarılır, her satırda `kaynak.py:satır -> hedef` etiketi vardır; tek dosya, betiksiz, CDN'siz, satır içi stilsiz.
- **SIEM:** `python -m veritas_gate export-siem --db audit_ledger.db --format cef|jsonl --out olaylar.cef` (ArcSight `CEF:0|VeritasGate|ShadowAIDLP|3.6|...` veya ECS 8.11 JSONL). Yalnız zaman, uygulama, hedef, tür, adet, 8 haneli parmak izi, önem, profil ve karar yazılır; CEF başlık ve uzantı değerlerinde `\`, `|`, `=` ve satır sonu kaçırılır.
- **A4 raporu:** "Regülasyon Eşleme Özeti" tablosu (KVKK Madde 12, EU AI Act Madde 50 / 2 Ağustos 2026, 2 Aralık 2026) raporun kendi sayılarını teknik kanıt olarak eşler; hukuki görüş değildir, tarihleri ve maddeleri hukuk danışmanınızla teyit edin.
- **Başlangıç kısayolu:** `install_veritas_startup.ps1` oturum açılışında Tk panelini değil `launch_veritas_gate.pyw --proxy` ile başsız proxy'yi başlatır.

## SIEM export, doctor, bundle, benchmark

```powershell
python -m veritas_gate export-siem --format ocsf --out findings.jsonl
python -m veritas_gate export-siem --format cef --out findings.cef
python -m veritas_gate doctor --json
python -m veritas_gate bench --requests 500 --json
python packaging/build_windows_bundle.py
```

`packaging/build_windows_bundle.py` writes `artifacts/release/veritas_gate_win_portable.zip` (no tests, git data, databases, keys or bytecode; it re-opens the zip and prints `CLEAN=True`). `install_veritas_startup.ps1` is an opt-in per-user autostart (a shortcut in your own Startup folder, `-Uninstall` removes it, no administrator rights).

## Evidence

```powershell
python -m veritas_gate verify-chain
python -m veritas_gate export-report --format html --out report.html
python -m veritas_gate export-report --format json --out report.json
```

The report holds periods, counts per category, p50/p95, the chain verdict (`VERIFIED` or `TAMPER_DETECTED`), the head
hash and a KVKK / GDPR / ISO-42001 mapping table. The mapping is informational, not legal advice.

## Limits worth knowing

- Removal of the newest ledger rows cannot be seen from the chain alone. Keep `head_hash` elsewhere and pass it back with `--anchor`.
- Detection is pattern plus checksum based. A secret in a shape no detector or policy rule knows is not caught.
- File airlock: text files must be UTF-8; a number in an Excel cell is masked only if it is a valid TCKN, card number or mobile number (any other number is kept); JSON is restored value by value, so only files written in the usual `json.dumps` style come back byte-identical.
- The beacon guard is a heuristic on query/path shape: it will not catch exfiltration that hides in a short, ordinary-looking URL.
- Injection detection is a pattern list: it catches the common phrasings, not every possible attack.
- The upstream provider still sees the structure of your text; only the sensitive values are replaced.

## Develop

```powershell
python -m pip install -e .[dev]
python -m pytest -q
ruff check .
```

## License & Commercial Inquiries

Released under the [BFTYYR Source-Available License v1.0](LICENSE) (`Copyright (c) 2026 BFTYYR`). Viewing, cloning, auditing, and non-commercial / personal evaluation under the **Pilot** tier (`$0`, 14-day audit-only evaluation) are permitted. Commercial, team, or production CI/enterprise use requires a valid offline commercial license key (`VG1.`, ECDSA P-256):

- **Pilot:** `$0` (14-day `audit-only` evaluation)
- **Team:** `$499 / month`
- **Enterprise:** `$2,500 / month`

To request a commercial offline license key, write to `behlulfaruk0@gmail.com`. See `docs/CUSTOMER_DEPLOYMENT_AND_PRICING.md` for offline verification details.
