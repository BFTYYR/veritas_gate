"use strict";
(() => {
  const $ = (id) => document.getElementById(id);
  const fragment = new URLSearchParams(location.hash.slice(1));
  const token = fragment.get("token") || "";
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
      showMode(stats.mode);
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

  refresh();
  setInterval(refresh, 4000);
})();
