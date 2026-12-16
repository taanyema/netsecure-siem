let sevChart = null;
let timeChart = null;

document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".tab-section").forEach((s) => s.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("tab-" + btn.dataset.tab).classList.add("active");

    if (btn.dataset.tab === "network") loadAssets();
    if (btn.dataset.tab === "admin") loadAdmin();
    if (btn.dataset.tab === "reports") refreshAll();
  });
});

function badgeHtml(sev) {
  return `<span class="badge b-${sev}">${sev}</span>`;
}

function statusSelectHtml(id, current) {
  return `
    <select onchange="changeStatus(${id}, this.value)">
      <option value="open" ${current === "open" ? "selected" : ""}>open</option>
      <option value="investigating" ${current === "investigating" ? "selected" : ""}>investigating</option>
      <option value="resolved" ${current === "resolved" ? "selected" : ""}>resolved</option>
    </select>
  `;
}

function renderCharts(stats) {
  const c = stats.by_severity;
  const sevCtx = document.getElementById("sevChart").getContext("2d");
  if (sevChart) sevChart.destroy();
  sevChart = new Chart(sevCtx, {
    type: "doughnut",
    data: {
      labels: ["Critical", "High", "Medium", "Low"],
      datasets: [
        {
          data: [c.critical, c.high, c.medium, c.low],
          backgroundColor: ["#ef4444", "#f97316", "#eab308", "#22c55e"],
        },
      ],
    },
    options: { plugins: { legend: { labels: { color: "#f1f5f9" } } } },
  });

  const tl = stats.timeline || [];
  const timeCtx = document.getElementById("timeChart").getContext("2d");
  if (timeChart) timeChart.destroy();
  timeChart = new Chart(timeCtx, {
    type: "line",
    data: {
      labels: tl.map((_, idx) => `#${idx + 1}`),
      datasets: [
        {
          label: "Alertes enregistrées",
          data: tl.map((_, idx) => idx + 1),
          borderColor: "#38bdf8",
          backgroundColor: "rgba(56, 189, 248, 0.2)",
          tension: 0.25,
          fill: true,
        },
      ],
    },
    options: {
      scales: {
        x: { ticks: { color: "#94a3b8" } },
        y: { ticks: { color: "#94a3b8" }, beginAtZero: true },
      },
      plugins: { legend: { labels: { color: "#f1f5f9" } } },
    },
  });
}

async function refreshAll() {
  const sRes = await fetch("/api/stats");
  const stats = await sRes.json();

  document.getElementById("k-events").textContent = stats.total_events;
  document.getElementById("k-alerts").textContent = stats.total_alerts;
  document.getElementById("k-crit").textContent = stats.by_severity.critical;
  document.getElementById("k-high").textContent = stats.by_severity.high;
  document.getElementById("k-med").textContent = stats.by_severity.medium;
  document.getElementById("k-low").textContent = stats.by_severity.low;

  document.getElementById("report-summary").textContent =
    `Total événements : ${stats.total_events} | Total alertes : ${stats.total_alerts} | Alertes ouvertes : ${stats.open_alerts}`;

  const topBody = document.getElementById("top-ips-body");
  topBody.innerHTML =
    (stats.top_ips || [])
      .map((x) => `<tr><td><code>${x.source_ip}</code></td><td>${x.alert_count}</td></tr>`)
      .join("") || `<tr><td colspan="2">Aucune donnée</td></tr>`;

  renderCharts(stats);
  await loadAlertsTable();
}

async function loadAlertsTable() {
  const params = new URLSearchParams({
    q: document.getElementById("f-q")?.value || "",
    severity: document.getElementById("f-sev")?.value || "",
    status: document.getElementById("f-status")?.value || "",
  });
  const res = await fetch("/api/alerts?" + params.toString());
  const rows = await res.json();

  const dashBody = document.getElementById("dash-alerts-body");
  dashBody.innerHTML =
    rows
      .slice(0, 8)
      .map(
        (r) => `
        <tr>
          <td>#${r.id}</td>
          <td>${badgeHtml(r.severity)}</td>
          <td><code>${r.source_ip}</code></td>
          <td><strong>${r.rule_name}</strong><br/><span style="color:#94a3b8">${r.explanation}</span></td>
          <td>${statusSelectHtml(r.id, r.status)}</td>
        </tr>
      `
      )
      .join("") || `<tr><td colspan="5">Aucune alerte</td></tr>`;

  const fullBody = document.getElementById("full-alerts-body");
  fullBody.innerHTML =
    rows
      .map(
        (r) => `
        <tr>
          <td>#${r.id}</td>
          <td>${r.timestamp}</td>
          <td>${badgeHtml(r.severity)}</td>
          <td><code>${r.source_ip}</code></td>
          <td><strong>${r.rule_name}</strong><br/><span style="color:#94a3b8">${r.explanation}</span></td>
          <td>${statusSelectHtml(r.id, r.status)}</td>
        </tr>
      `
      )
      .join("") || `<tr><td colspan="6">Aucune alerte trouvée</td></tr>`;
}

async function changeStatus(id, status) {
  await fetch(`/api/alerts/${id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status }),
  });
  refreshAll();
}

async function ingestJson() {
  const raw = document.getElementById("json-input").value;
  const msg = document.getElementById("ingest-msg");
  try {
    const parsed = JSON.parse(raw);
    const res = await fetch("/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(parsed),
    });
    const out = await res.json();
    msg.textContent = res.ok
      ? `Ingéré : ${out.events_ingested} événement(s), ${out.alerts_created} alerte(s) créée(s).`
      : out.error || "Erreur d'ingestion";
    refreshAll();
  } catch (e) {
    msg.textContent = "JSON invalide : vérifiez la syntaxe.";
  }
}

async function simBruteForce() {
  const batch = Array.from({ length: 5 }, (_, i) => ({
    timestamp: new Date(Date.now() - (4 - i) * 5000).toISOString(),
    source_ip: "192.168.1.50",
    username: "root",
    event_type: "login_failed",
    severity: "medium",
    details: "Échec authentification SSH",
  }));
  await fetch("/api/ingest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(batch),
  });
  refreshAll();
}

async function simSuspiciousEvent() {
  await fetch("/api/ingest", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify([
      {
        timestamp: new Date().toISOString(),
        source_ip: "203.0.113.77",
        username: "svc_backup",
        event_type: "privilege_escalation",
        severity: "critical",
        details: "Élévation de privilèges non autorisée détectée",
      },
    ]),
  });
  refreshAll();
}

async function loadAssets() {
  const res = await fetch("/api/assets");
  const rows = await res.json();
  document.getElementById("assets-body").innerHTML = rows
    .map(
      (a) => `
      <tr>
        <td>${a.hostname}</td>
        <td><code>${a.ip_address}</code></td>
        <td>${a.role}</td>
        <td>${a.authorized ? '<span class="ok">Autorisé</span>' : '<span class="warn">Hors périmètre</span>'}</td>
        <td>${a.status}</td>
        <td>${a.last_seen}</td>
      </tr>
    `
    )
    .join("");
}

async function saveAsset() {
  const payload = {
    hostname: document.getElementById("a-host").value,
    ip_address: document.getElementById("a-ip").value,
    role: document.getElementById("a-role").value,
    authorized: document.getElementById("a-auth").value === "1",
  };
  const res = await fetch("/api/assets", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const out = await res.json();
  document.getElementById("asset-msg").textContent = res.ok
    ? `Équipement ${out.ip_address} enregistré.`
    : out.error || "Erreur";
  loadAssets();
}

async function loadAdmin() {
  const res = await fetch("/api/admin");
  const data = await res.json();
  document.getElementById("cfg-threshold").value = data.settings.brute_force_threshold;
  document.getElementById("cfg-window").value = data.settings.window_minutes;
  document.getElementById("audit-body").innerHTML = (data.audit_logs || [])
    .map((l) => `<tr><td>#${l.id}</td><td>${l.timestamp}</td><td>${l.actor}</td><td>${l.action}</td></tr>`)
    .join("");
}

async function saveSettings() {
  const res = await fetch("/api/admin/settings", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      brute_force_threshold: Number(document.getElementById("cfg-threshold").value),
      window_minutes: Number(document.getElementById("cfg-window").value),
    }),
  });
  const out = await res.json();
  document.getElementById("admin-msg").textContent =
    `Paramètres enregistrés : seuil=${out.brute_force_threshold}, fenêtre=${out.window_minutes} min.`;
  loadAdmin();
}

refreshAll();
