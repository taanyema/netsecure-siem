const state = {
  alerts: [],
  eventsCount: 0,
  network: [],
  audit: [],
  config: { threshold: 5, windowMinutes: 5, ewmaLambda: 0.3 },
};

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function switchTab(tabName) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabName);
  });
  document.querySelectorAll(".panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `tab-${tabName}`);
  });
}

function computeEwmaClient(series, lam = 0.3, mu0 = 1.0, sigma0 = 1.0, L = 2.0) {
  if (!series.length) {
    return { zScore: mu0, ucl: mu0 + L * sigma0, isAnomaly: false };
  }
  let z = mu0;
  let ucl = mu0 + L * sigma0;
  series.forEach((x, idx) => {
    const i = idx + 1;
    z = lam * x + (1 - lam) * z;
    const varFactor = (lam / (2 - lam)) * (1 - Math.pow(1 - lam, 2 * i));
    ucl = mu0 + L * sigma0 * Math.sqrt(Math.max(varFactor, 1e-9));
  });
  return {
    zScore: Number(z.toFixed(4)),
    ucl: Number(ucl.toFixed(4)),
    isAnomaly: z > ucl,
  };
}

function computeEntropyClient(items) {
  if (!items.length) return 0;
  const counts = {};
  items.forEach((item) => {
    counts[item] = (counts[item] || 0) + 1;
  });
  const total = items.length;
  let entropy = 0;
  Object.values(counts).forEach((count) => {
    const p = count / total;
    if (p > 0) entropy -= p * Math.log2(p);
  });
  return Number(entropy.toFixed(4));
}

function renderKpis() {
  const totalAlerts = state.alerts.length;
  const crit = state.alerts.filter((a) => a.severity === "CRITICAL").length;
  const high = state.alerts.filter((a) => a.severity === "HIGH").length;
  document.getElementById("kpi-events").textContent = state.eventsCount;
  document.getElementById("kpi-alerts").textContent = totalAlerts;
  document.getElementById("kpi-crit").textContent = crit;
  document.getElementById("kpi-high").textContent = high;
}

function renderAlertsTables() {
  const q = (document.getElementById("filter-q")?.value || "").trim().toLowerCase();
  const sev = document.getElementById("filter-sev")?.value || "";
  const status = document.getElementById("filter-status")?.value || "";

  const filtered = state.alerts.filter((a) => {
    const matchQ =
      !q ||
      String(a.source_ip || "").toLowerCase().includes(q) ||
      String(a.rule || "").toLowerCase().includes(q) ||
      String(a.description || "").toLowerCase().includes(q);
    const matchSev = !sev || a.severity === sev;
    const matchStatus = !status || (a.status || "open") === status;
    return matchQ && matchSev && matchStatus;
  });

  const dashBody = document.getElementById("dashboard-alerts-body");
  dashBody.innerHTML =
    filtered
      .slice(0, 10)
      .map(
        (a, idx) => `
      <tr>
        <td>#${escapeHtml(a.id ?? idx + 1)}</td>
        <td><span class="badge sev-${escapeHtml(a.severity || "LOW")}">${escapeHtml(a.severity || "LOW")}</span></td>
        <td>${escapeHtml(a.source_ip)}</td>
        <td><strong>${escapeHtml(a.rule)}</strong><br><span style="color:var(--muted);font-size:0.8rem">${escapeHtml(a.description || "")}</span></td>
        <td>${escapeHtml(a.status || "open")}</td>
      </tr>`
      )
      .join("") || `<tr><td colspan="5">Aucune alerte enregistrée.</td></tr>`;

  const alertsBody = document.getElementById("alerts-table-body");
  alertsBody.innerHTML =
    filtered
      .map(
        (a, idx) => `
      <tr>
        <td>#${escapeHtml(a.id ?? idx + 1)}</td>
        <td>${escapeHtml(a.timestamp || "")}</td>
        <td><span class="badge sev-${escapeHtml(a.severity || "LOW")}">${escapeHtml(a.severity || "LOW")}</span></td>
        <td>${escapeHtml(a.source_ip)}</td>
        <td>${escapeHtml(a.rule)}</td>
        <td>${escapeHtml(a.status || "open")}</td>
      </tr>`
      )
      .join("") || `<tr><td colspan="6">Aucune alerte correspondante.</td></tr>`;
}

function renderNetwork() {
  const body = document.getElementById("network-body");
  body.innerHTML =
    state.network
      .map(
        (n) => `
      <tr>
        <td>${escapeHtml(n.role || n.hostname || "Équipement")}</td>
        <td>${escapeHtml(n.perimeter || "Autorisé")}</td>
        <td>${escapeHtml(n.status || "online")}</td>
        <td>${escapeHtml(n.last_seen || "-")}</td>
      </tr>`
      )
      .join("") || `<tr><td colspan="4">Aucun équipement enregistré.</td></tr>`;
}

function renderAudit() {
  const body = document.getElementById("audit-body");
  body.innerHTML =
    state.audit
      .map(
        (item) => `
      <tr>
        <td>${escapeHtml(item.timestamp || "")}</td>
        <td>${escapeHtml(item.actor || "system")}</td>
        <td>${escapeHtml(item.action || "")}</td>
      </tr>`
      )
      .join("") || `<tr><td colspan="3">Aucune entrée d'audit.</td></tr>`;
}

function pushAudit(actor, action) {
  state.audit.unshift({
    timestamp: new Date().toISOString(),
    actor,
    action,
  });
  renderAudit();
}

async function fetchInitialData() {
  try {
    const res = await fetch("/api/alerts");
    if (res.ok) {
      const data = await res.json();
      if (Array.isArray(data)) {
        state.alerts = data;
      } else if (Array.isArray(data.alerts)) {
        state.alerts = data.alerts;
        state.eventsCount = data.events_count ?? state.eventsCount;
      }
    }
  } catch (_) {
    // Garde l'état local si l'API n'est pas encore branchée
  }
  renderKpis();
  renderAlertsTables();
  renderNetwork();
  renderAudit();
}

async function ingestEvents(events, targetStatusId) {
  const statusEl = document.getElementById(targetStatusId);
  try {
    const res = await fetch("/api/ingest", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(events),
    });
    if (res.ok) {
      const data = await res.json();
      statusEl.textContent = data.message || `Ingéré : ${events.length} événement(s).`;
      await fetchInitialData();
      pushAudit("analyst", `Ingestion de ${events.length} événement(s)`);
      return;
    }
  } catch (_) {
    // Repli local pour démonstration
  }

  state.eventsCount += events.length;
  events.forEach((ev, i) => {
    state.alerts.unshift({
      id: state.alerts.length + i + 1,
      timestamp: ev.timestamp || new Date().toISOString(),
      source_ip: ev.source_ip || "192.168.1.50",
      severity: String(ev.severity || "HIGH").toUpperCase(),
      rule: `Règle ${ev.event_type || "alerte"}`,
      description: ev.details || "Événement analysé",
      status: "open",
    });
  });
  statusEl.textContent = `Simulé localement : ${events.length} événement(s) ajouté(s).`;
  renderKpis();
  renderAlertsTables();
  pushAudit("analyst", `Simulation de ${events.length} événement(s)`);
}

function bindEvents() {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchTab(btn.dataset.tab));
  });

  document.querySelectorAll(".hub-card").forEach((card) => {
    card.addEventListener("click", () => switchTab(card.dataset.jump));
  });

  document.getElementById("btn-refresh").addEventListener("click", fetchInitialData);
  document.getElementById("btn-filter").addEventListener("click", renderAlertsTables);

  document.getElementById("btn-sim-bf").addEventListener("click", () => {
    const batch = Array.from({ length: 6 }, (_, i) => ({
      timestamp: new Date().toISOString(),
      source_ip: "192.168.1.50",
      username: `user_${i}`,
      event_type: "login_failed",
      severity: "high",
      details: "Simulation Brute Force",
    }));
    ingestEvents(batch, "sim-status");
  });

  document.getElementById("btn-sim-crit").addEventListener("click", () => {
    ingestEvents(
      [
        {
          timestamp: new Date().toISOString(),
          source_ip: "203.0.113.77",
          username: "svc_backup",
          event_type: "privilege_escalation",
          severity: "critical",
          details: "Élévation de privilèges hors périmètre",
        },
      ],
      "sim-status"
    );
  });

  document.getElementById("btn-ingest").addEventListener("click", () => {
    const raw = document.getElementById("json-input").value;
    const statusEl = document.getElementById("ingest-status");
    try {
      const parsed = JSON.parse(raw);
      const list = Array.isArray(parsed) ? parsed : [parsed];
      ingestEvents(list, "ingest-status");
    } catch (err) {
      statusEl.textContent = `JSON invalide : ${err.message}`;
    }
  });

  document.getElementById("btn-calc-ewma").addEventListener("click", () => {
    const series = document
      .getElementById("ewma-series")
      .value.split(",")
      .map((v) => Number(v.trim()))
      .filter((n) => !Number.isNaN(n));
    const lam = Number(document.getElementById("ewma-lambda").value) || 0.3;
    const res = computeEwmaClient(series, lam);
    document.getElementById("ewma-result").textContent =
      `Z_t = ${res.zScore} | UCL = ${res.ucl} | Anomalie : ${res.isAnomaly ? "OUI" : "NON"}`;
  });

  document.getElementById("btn-calc-entropy").addEventListener("click", () => {
    const items = document
      .getElementById("entropy-items")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const h = computeEntropyClient(items);
    document.getElementById("entropy-result").textContent = `Entropie de Shannon H(X) = ${h} bits`;
  });

  document.getElementById("btn-net-save").addEventListener("click", () => {
    const host = document.getElementById("net-host").value.trim();
    const ip = document.getElementById("net-ip").value.trim();
    const role = document.getElementById("net-role").value.trim();
    const status = document.getElementById("net-status").value;
    const msg = document.getElementById("net-status-msg");
    if (!ip) {
      msg.textContent = "Veuillez saisir une adresse IP.";
      return;
    }
    state.network.unshift({
      hostname: host || ip,
      role: `${role || "Équipement"} (${ip})`,
      perimeter: status === "outside" ? "Hors périmètre" : "Autorisé",
      status: "online",
      last_seen: new Date().toISOString(),
    });
    renderNetwork();
    msg.textContent = `Équipement ${ip} enregistré.`;
    pushAudit("admin", `Mise à jour périmètre réseau : ${ip}`);
  });

  document.getElementById("btn-cfg-save").addEventListener("click", () => {
    state.config = {
      threshold: Number(document.getElementById("cfg-threshold").value) || 5,
      windowMinutes: Number(document.getElementById("cfg-window").value) || 5,
      ewmaLambda: Number(document.getElementById("cfg-lambda").value) || 0.3,
    };
    document.getElementById("cfg-status").textContent =
      `Paramètres enregistrés : seuil=${state.config.threshold}, fenêtre=${state.config.windowMinutes} min, λ=${state.config.ewmaLambda}.`;
    pushAudit(
      "admin",
      `Règles mises à jour : seuil=${state.config.threshold}, fenêtre=${state.config.windowMinutes}, λ=${state.config.ewmaLambda}`
    );
  });
}

document.addEventListener("DOMContentLoaded", () => {
  bindEvents();
  fetchInitialData();
});
