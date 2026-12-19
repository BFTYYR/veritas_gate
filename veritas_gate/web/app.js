"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const fragment = new URLSearchParams(location.hash.slice(1));
  const token = fragment.get("token") || "";
  if (token) history.replaceState(null, "", location.pathname + location.search);
  const MODE_NOTE = {
    AUDIT_ONLY: "Veri olduğu gibi gider; yalnız sayılar deftere yazılır.",
    REDACT_FORWARD: "Hassas veri jetona çevrilir; yanıt gelince asıl değerler geri konur.",
    BLOCK_ON_LEAK: "Yüksek riskli sır bulunursa istek hiç dışarı çıkmaz (HTTP 403).",
  };
  const SAMPLE = [
    "Merhaba, IBAN'ım TR330006100519786457841326, TCKN 10000000146.",
    "Kartım 4111 1111 1111 1111, telefonum +90 532 123 45 67, e-posta ayse.yilmaz@sirket-ornek.com.",
    "API anahtarı: sk-" + "proj-Ab3dE5gH7jK9mN1pQ3rS5tU7vW9xY1zA3bC5dE7f. Toplantı 07.12.2026, tutar 12.500 TL, sürüm 1.1.2.",
  ].join("\n");

  async function api(path, options = {}) {
    const headers = { "Content-Type": "application/json" };
    if (token) headers["X-VeritasGate-Token"] = token;
    const response = await fetch(path, { ...options, headers: { ...headers, ...(options.headers || {}) }, cache: "no-store" });
    return { status: response.status, body: await response.json() };
  }

  function setHealth(state, text) {
    $("health").dataset.state = state;
    $("health-text").textContent = text;
  }

  async function refresh() {
    try {
      const health = await api("/api/health");
      if (health.status !== 200) {
        setHealth("down", health.status === 401 ? "Yetkisiz: adrese #token=… ekleyin" : "Hata " + health.status);
        return;
      }
      setHealth(health.body.status === "ok" ? "ok" : "degraded", health.body.status === "ok" ? "Bağlı · defter sağlam · v" + health.body.version : "Kısmi: defter " + health.body.ledger);
      const stats = (await api("/api/stats")).body;
      $("stat-blocked").textContent = String(stats.blocked_requests);
      $("stat-entities").textContent = String(stats.entities_total);
      $("stat-requests").textContent = String(stats.requests);
      $("stat-ledger").textContent = String(stats.ledger_entries);
      $("stat-mcp").textContent = String(stats.mcp_calls);
      $("stat-idpi").textContent = String(stats.idpi_blocked);
      $("stat-poison").textContent = String(stats.tool_poisoning || 0);
      $("stat-rug").textContent = String(stats.rug_pulls || 0);
      $("stat-beacon").textContent = String(stats.exfil_beacons || 0);
      const lat = stats.latency_ms || {};
      $("lat-p50").textContent = lat.p50 == null ? "–" : lat.p50.toFixed(1);
      $("lat-p95").textContent = lat.p95 == null ? "–" : lat.p95.toFixed(1);
      showMode(stats.mode);
      await refreshWatch();
      await refreshPolicy();  // after the mode is shown: the policy summary must never delay the primary state
    } catch (error) {
      setHealth("down", "Bağlantı yok");
    }
  }

  function showMode(mode) {
    for (const button of document.querySelectorAll(".mode")) button.setAttribute("aria-pressed", String(button.dataset.mode === mode));
    $("mode-note").textContent = MODE_NOTE[mode] || "";
  }

  for (const button of document.querySelectorAll(".mode")) {
    button.addEventListener("click", async () => {
      const result = await api("/api/policy", { method: "POST", body: JSON.stringify({ mode: button.dataset.mode }) });
      if (result.status === 200) showMode(result.body.mode);
    });
  }

  // ---- active clipboard watchdog ---------------------------------------------------------------------------------
  const WATCH_NOTE = {
    off: "Nöbetçi kapalı.",
    AUDIT_ONLY: "Denetim: hassas veri bulununca yalnız sayılar deftere yazılır; pano değişmez.",
    AUTO_MASK: "Otomatik Maske: hassas veri kopyalanınca pano jetonlu metinle değişir; gerçek değerler şifreli kasaya yazılır.",
  };
  function showWatch(status) {
    const active = status.enabled ? status.mode : "off";
    for (const button of document.querySelectorAll(".wmode")) button.setAttribute("aria-pressed", String(button.dataset.watch === active));
    $("watch-count").textContent = String(status.events_total);
    $("watch-note").textContent = WATCH_NOTE[active] || "";
  }
  async function refreshWatch() {
    const result = await api("/api/clipboard-watch/status");
    if (result.status === 200) showWatch(result.body);
  }
  for (const button of document.querySelectorAll(".wmode")) {
    button.addEventListener("click", async () => {
      const off = button.dataset.watch === "off";
      const result = await api("/api/clipboard-watch/toggle", { method: "POST", body: JSON.stringify({ mode: off ? "AUDIT_ONLY" : button.dataset.watch, enabled: !off }) });
      if (result.status === 200) showWatch(result.body);
      else $("watch-note").textContent = "Pano nöbetçisi başlatılamadı (" + result.status + ")";
    });
  }

  $("lab-sample").addEventListener("click", () => { $("lab-input").value = SAMPLE; });
  $("lab-run").addEventListener("click", async () => {
    const result = await api("/api/test-sanitize", { method: "POST", body: JSON.stringify({ text: $("lab-input").value }) });
    if (result.status !== 200) { $("lab-masked").textContent = "Hata: " + result.status; return; }
    $("lab-masked").textContent = result.body.sanitized;
    $("lab-restored").textContent = result.body.restored;
    const chips = $("lab-counts");
    chips.replaceChildren();
    for (const [kind, count] of Object.entries(result.body.counts)) {
      const item = document.createElement("li");
      item.textContent = kind + " × " + count;
      chips.appendChild(item);
    }
    refresh();
  });

  $("chain-verify").addEventListener("click", async () => {
    const out = $("chain-result");
    const result = await api("/api/verify-chain");
    if (result.status !== 200) { out.dataset.state = "tamper"; out.textContent = "Doğrulama yapılamadı (" + result.status + ")"; return; }
    const ok = result.body.status === "OK";
    out.dataset.state = ok ? "ok" : "tamper";
    out.textContent = ok
      ? "ZİNCİR SAĞLAM · " + result.body.entries + " kayıt · uç özet " + result.body.head_hash.slice(0, 16) + "…"
      : "MÜDAHALE TESPİT EDİLDİ · kayıt " + result.body.first_bad_seq + " · " + result.body.reason;
  });

  async function download(format) {
    const status = $("report-status");
    status.textContent = "Rapor hazırlanıyor…";
    try {
      const response = await fetch("/api/export-report?format=" + format, { headers: token ? { "X-VeritasGate-Token": token } : {}, cache: "no-store" });
      if (response.status !== 200) { status.textContent = "Rapor alınamadı (" + response.status + ")"; return; }
      const link = document.createElement("a");
      link.href = URL.createObjectURL(await response.blob());
      link.download = "veritas_gate_denetim_raporu." + format;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 4000);
      status.textContent = "İndirildi: " + link.download;
    } catch (error) {
      status.textContent = "Rapor alınamadı: sunucuya ulaşılamıyor";
    }
  }
  $("report-html").addEventListener("click", () => download("html"));
  $("report-json").addEventListener("click", () => download("json"));

  async function refreshAudit() {
    try {
      const result = await api("/api/audit-status");
      if (result.status !== 200) return;
      const body = result.body;
      const audit = body.audit;
      $("audit-state").textContent = body.audit_enabled ? (body.audit_only ? "aktif (engellemez)" : "beklemede") : "kapalı";
      $("audit-redaction").textContent = body.redaction_mode;
      $("audit-profile").textContent = String(body.profile || "default");
      const lock = body.supply_chain || { status: "NOT_CONFIGURED", locked_files: 0, capability_count: 0, seal_short: "" };
      $("lock-status").textContent = lock.status;
      $("lock-row").dataset.state = lock.status === "TAMPERED" ? "tamper" : (lock.status === "VERIFIED" ? "ok" : "idle");
      $("lock-detail").textContent = lock.status === "VERIFIED" ? lock.locked_files + " dosya · " + lock.capability_count + " yetenek · " + lock.seal_short : (lock.status === "TAMPERED" ? "ALARM: kilit mührü doğrulanamadı" : "isteğe bağlı");
      $("audit-leaks").textContent = String(audit ? audit.leaks : 0);
      $("audit-score").textContent = String(audit ? audit.score : 0);
      $("audit-telemetry").textContent = "%" + String(body.telemetry_completeness_pct === undefined ? 100 : body.telemetry_completeness_pct);
      const lost = body.dropped_events || 0;
      $("audit-telemetry-warn").hidden = lost === 0;
      $("audit-telemetry-warn").textContent = lost === 0 ? "" : "Uyarı: " + lost + " olay düştü";
      $("audit-note").textContent = audit
        ? "Son 7 gün: " + audit.events + " kayıt, " + audit.distinct_values + " farklı değer · skor: " + audit.score_label
        : "Denetim kapalı: serve --mode audit-only ile başlatın.";
    } catch (error) {
      $("audit-note").textContent = "Denetim durumu alınamadı";
    }
  }
  $("audit-report").addEventListener("click", async () => {
    const note = $("audit-note");
    note.textContent = "Rapor hazırlanıyor…";
    try {
      const response = await fetch("/api/shadow-report", { headers: token ? { "X-VeritasGate-Token": token } : {}, cache: "no-store" });
      if (response.status !== 200) { note.textContent = response.status === 404 ? "Önce --mode audit-only ile denetimi başlatın." : "Rapor alınamadı (" + response.status + ")"; return; }
      const link = document.createElement("a");
      link.href = URL.createObjectURL(await response.blob());
      link.download = "shadow_ai_risk_raporu.html";
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(link.href), 4000);
      note.textContent = "İndirildi: " + link.download;
    } catch (error) {
      note.textContent = "Rapor alınamadı: sunucuya ulaşılamıyor";
    }
  });

  let snippets = null;
  let current = "claude-code";
  function showSnippet(target) {
    current = target;
    for (const tab of document.querySelectorAll(".tab")) tab.setAttribute("aria-pressed", String(tab.dataset.target === target));
    $("snippet-body").textContent = snippets ? snippets.targets[target] : "";
    $("copy-status").textContent = "";
  }
  async function toggleConnect() {
    const panel = $("connect-panel");
    const open = panel.dataset.open !== "true";
    if (open && snippets === null) {
      const result = await api("/api/snippets");
      if (result.status !== 200) { $("copy-status").textContent = "Ayarlar alınamadı (" + result.status + ")"; return; }
      snippets = result.body;
    }
    panel.dataset.open = String(open);
    if (open) panel.removeAttribute("inert"); else panel.setAttribute("inert", "");
    $("connect-toggle").setAttribute("aria-expanded", String(open));
    $("connect-toggle").textContent = open ? "Bağlantı ayarlarını gizle" : "Bağlantı ayarlarını göster";
    if (open) showSnippet(current);
  }
  $("connect-toggle").addEventListener("click", toggleConnect);
  for (const tab of document.querySelectorAll(".tab")) tab.addEventListener("click", () => showSnippet(tab.dataset.target));
  $("snippet-copy").addEventListener("click", async () => {
    const text = $("snippet-body").textContent;
    try {
      await navigator.clipboard.writeText(text);
      $("copy-status").textContent = "Kopyalandı";
    } catch (error) {
      const range = document.createRange();
      range.selectNodeContents($("snippet-body"));
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      $("copy-status").textContent = "Metin seçildi: Ctrl+C ile kopyalayın";
    }
  });

  // ---- file airlock ----------------------------------------------------------------------------------------------
  const MAX_FILE = 5 * 1024 * 1024;
  let maskedFile = null;

  function toBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i += 1) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }
  function fromBase64(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }
  function setReveal(panel, open) {
    panel.dataset.open = String(open);
    if (open) panel.removeAttribute("inert"); else panel.setAttribute("inert", "");
  }
  function saveBlob(blob, name) {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = name;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 4000);
  }

  async function airlock(file) {
    const status = $("airlock-status");
    maskedFile = null;
    setReveal($("airlock-result"), false);
    if (file.size > MAX_FILE) { status.textContent = "Dosya 5 MB sınırını aşıyor."; return; }
    status.textContent = "Maskeleniyor: " + file.name;
    const bytes = new Uint8Array(await file.arrayBuffer());
    const result = await api("/api/sanitize-file", { method: "POST", body: JSON.stringify({ filename: file.name, content_base64: toBase64(bytes) }) });
    if (result.status !== 200) {
      const error = result.body.error || {};
      status.textContent = "Reddedildi (" + result.status + "): " + (error.type || "hata") + (error.message ? " · " + error.message : "");
      return;
    }
    const total = Object.values(result.body.entity_counts).reduce((sum, n) => sum + n, 0);
    status.textContent = file.name + " · " + total + " değer maskelendi · oturum " + result.body.session_id.slice(0, 8);
    const chips = $("airlock-counts");
    chips.replaceChildren();
    for (const [kind, count] of Object.entries(result.body.entity_counts)) {
      const item = document.createElement("li");
      item.textContent = kind + " × " + count;
      chips.appendChild(item);
    }
    maskedFile = { name: "maskeli_" + file.name, bytes: fromBase64(result.body.content_base64) };
    setReveal($("airlock-result"), true);
    refresh();
  }

  $("airlock-file").addEventListener("change", (event) => {
    const file = event.target.files[0];
    if (file) airlock(file);
  });
  const zone = $("drop-zone");
  for (const name of ["dragenter", "dragover"]) zone.addEventListener(name, (event) => { event.preventDefault(); zone.dataset.over = "true"; });
  for (const name of ["dragleave", "drop"]) zone.addEventListener(name, (event) => { event.preventDefault(); zone.dataset.over = "false"; });
  zone.addEventListener("drop", (event) => {
    const file = event.dataTransfer && event.dataTransfer.files[0];
    if (file) airlock(file);
  });
  $("airlock-download").addEventListener("click", () => {
    if (maskedFile) saveBlob(new Blob([maskedFile.bytes], { type: "application/octet-stream" }), maskedFile.name);
  });

  // ---- SIEM export -----------------------------------------------------------------------------------------------
  async function siem(format, name) {
    const status = $("siem-status");
    status.textContent = "Dışa aktarım hazırlanıyor…";
    try {
      const response = await fetch("/api/export-siem?format=" + format, { headers: token ? { "X-VeritasGate-Token": token } : {}, cache: "no-store" });
      if (response.status !== 200) { status.textContent = "Dışa aktarım alınamadı (" + response.status + ")"; return; }
      saveBlob(await response.blob(), name);
      status.textContent = "İndirildi: " + name;
    } catch (error) {
      status.textContent = "Dışa aktarım alınamadı: sunucuya ulaşılamıyor";
    }
  }
  $("siem-ocsf").addEventListener("click", () => siem("ocsf", "veritas_gate_ocsf_1.9.0.jsonl"));
  $("siem-cef").addEventListener("click", () => siem("cef", "veritas_gate_arcsight.cef"));

  // ---- management panel (config, SIEM, support bundle) -------------------------------------------------------
  const PROFILES = ["default", "agency-code", "legal-nda", "finance-kvkk", "strict-all"];
  const authHeaders = () => (token ? { "X-VeritasGate-Token": token } : {});
  for (const name of PROFILES) {
    const option = document.createElement("option");
    option.value = name;
    option.textContent = name;
    $("cfg-profile").appendChild(option);
  }
  async function saveConfig() {
    const status = $("manage-status");
    const body = { mode: $("cfg-mode").value, profile: $("cfg-profile").value, redaction_mode: $("cfg-redaction").value };
    try {
      const result = await api("/api/cockpit/config", { method: "POST", body: JSON.stringify(body) });
      status.textContent = result.status === 200
        ? "Uygulandı: " + result.body.mode + " · " + result.body.profile + " · " + result.body.redaction_mode + (result.body.saved ? " (kaydedildi)" : " (kaydedilemedi)")
        : "Ayar reddedildi (" + result.status + ")";
    } catch (error) {
      status.textContent = "Ayar uygulanamadı: sunucuya ulaşılamıyor";
    }
    refresh();
  }
  async function managedDownload(path, name) {
    const status = $("manage-status");
    status.textContent = "Hazırlanıyor…";
    try {
      const response = await fetch(path, { headers: authHeaders(), cache: "no-store" });
      if (response.status !== 200) { status.textContent = "İndirilemedi (" + response.status + ")"; return; }
      saveBlob(await response.blob(), name);
      status.textContent = "İndirildi: " + name;
    } catch (error) {
      status.textContent = "İndirilemedi: sunucuya ulaşılamıyor";
    }
  }
  $("cfg-save").addEventListener("click", saveConfig);
  $("dl-cef").addEventListener("click", () => managedDownload("/api/cockpit/export-siem?format=cef", "veritas_gate_siem.cef"));
  $("dl-jsonl").addEventListener("click", () => managedDownload("/api/cockpit/export-siem?format=jsonl", "veritas_gate_siem.jsonl"));
  $("dl-bundle").addEventListener("click", () => managedDownload("/api/cockpit/support-bundle", "support_bundle.zip"));
  api("/api/audit-status").then((result) => {
    if (result.status !== 200) return;
    $("cfg-profile").value = result.body.profile;
    $("cfg-redaction").value = result.body.redaction_mode;
    $("cfg-mode").value = result.body.audit_only ? "audit-only" : "enforce";
  }).catch(() => {});

  async function refreshPolicy() {
    const result = await api("/api/policy");
    if (result.status !== 200) return;
    const policy = result.body.policy || {};
    const hosts = policy.allowed_upstream_hosts || [];
    const quotas = Object.keys(policy.agent_quotas || {}).length;
    $("allowlist-summary").textContent = (hosts.length
      ? "Sağlayıcı beyaz listesi AÇIK: " + hosts.join(", ")
      : "Sağlayıcı beyaz listesi kapalı · erişilen: " + (result.body.upstream_hosts || []).join(", ")) + " · ajan kotası: " + quotas;
  }

  refresh();
  refreshAudit();
  setInterval(refresh, 4000);
  setInterval(refreshAudit, 4000);
})();
