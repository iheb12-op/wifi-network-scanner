/**
 * dashboard.js
 * -------------
 * Loads the latest scan analysis and renders: stat cards, security /
 * channel / vendor charts, live signal monitoring chart, rogue AP
 * warnings, and the searchable/filterable/sortable networks table.
 */

let allAccessPoints = [];
let securityChartInstance, channelChartInstance, vendorChartInstance, signalChartInstance;

const SECURITY_COLORS = {
  Open: "#dc3545",
  WEP: "#dc3545",
  WPA: "#ffc107",
  WPA2: "#198754",
  WPA3: "#20c997",
  Unknown: "#6c757d",
};

function chartTextColor() {
  return getComputedStyle(document.documentElement).getPropertyValue("--bs-body-color") || "#e8e8ea";
}

function chartGridColor() {
  return getComputedStyle(document.documentElement).getPropertyValue("--bs-border-color") || "#333";
}

async function loadDashboard() {
  const res = await fetch("/api/scan/latest");
  const data = await res.json();

  allAccessPoints = data.access_points || [];

  renderStatCards(data.stats, data.health);
  renderSecurityChart(data.security.security_counts);
  renderChannelChart(data.channels);
  renderVendorChart(data.vendors.vendor_counts);
  renderRogueWarnings(data.rogue_warnings);
  populateSignalApSelect(allAccessPoints);
  renderTable();
}

function renderStatCards(stats, health) {
  document.getElementById("statTotal").textContent = stats.total_networks;
  document.getElementById("statOpen").textContent = stats.open_networks;
  document.getElementById("statHidden").textContent = stats.hidden_networks;
  document.getElementById("statHealth").textContent = health.overall_score + "/100";
}

function renderSecurityChart(securityCounts) {
  const ctx = document.getElementById("securityChart");
  const labels = Object.keys(securityCounts || {});
  const values = Object.values(securityCounts || {});
  const colors = labels.map(l => SECURITY_COLORS[l] || "#6c757d");

  if (securityChartInstance) securityChartInstance.destroy();
  securityChartInstance = new Chart(ctx, {
    type: "doughnut",
    data: { labels, datasets: [{ data: values, backgroundColor: colors }] },
    options: {
      plugins: { legend: { position: "bottom", labels: { color: chartTextColor() } } },
    },
  });
}

function renderChannelChart(channels) {
  const ctx = document.getElementById("channelChart");
  const util = channels.channel_utilization || {};
  const labels = Object.keys(util).map(c => "Ch " + c);
  const values = Object.values(util);

  if (channelChartInstance) channelChartInstance.destroy();
  channelChartInstance = new Chart(ctx, {
    type: "bar",
    data: { labels, datasets: [{ label: "Réseaux", data: values, backgroundColor: "#0d6efd" }] },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: chartTextColor() }, grid: { color: chartGridColor() } },
        y: { ticks: { color: chartTextColor() }, grid: { color: chartGridColor() }, beginAtZero: true },
      },
    },
  });

  const rec = document.getElementById("channelRecommendation");
  if (channels.recommended_channel) {
    rec.textContent = `Canal recommandé : ${channels.recommended_channel} (${channels.recommended_band})`;
  }
}

function renderVendorChart(vendorCounts) {
  const ctx = document.getElementById("vendorChart");
  const labels = Object.keys(vendorCounts || {});
  const values = Object.values(vendorCounts || {});

  if (vendorChartInstance) vendorChartInstance.destroy();
  vendorChartInstance = new Chart(ctx, {
    type: "pie",
    data: {
      labels,
      datasets: [{
        data: values,
        backgroundColor: ["#0d6efd", "#198754", "#ffc107", "#dc3545", "#20c997", "#6610f2", "#fd7e14"],
      }],
    },
    options: {
      plugins: { legend: { position: "bottom", labels: { color: chartTextColor() } } },
    },
  });
}

function renderRogueWarnings(warnings) {
  const row = document.getElementById("warningsRow");
  const alertBox = document.getElementById("rogueWarningsAlert");
  const list = document.getElementById("rogueWarningsList");

  if (!warnings || warnings.length === 0) {
    row.style.display = "none";
    return;
  }

  row.style.display = "block";
  alertBox.style.display = "block";
  list.innerHTML = warnings.map(w => `<li><strong>${w.ssid}</strong> — ${w.reason}: ${w.details}</li>`).join("");
}

function populateSignalApSelect(accessPoints) {
  const select = document.getElementById("signalApSelect");
  const sorted = [...accessPoints].sort((a, b) => b.signal_dbm - a.signal_dbm);
  select.innerHTML = sorted.map(
    ap => `<option value="${ap.bssid}">${ap.ssid || "<Hidden>"} (${ap.bssid})</option>`
  ).join("");

  select.onchange = () => loadSignalHistory(select.value);
  if (sorted.length > 0) loadSignalHistory(sorted[0].bssid);
}

async function loadSignalHistory(bssid) {
  const res = await fetch(`/api/signal-history/${encodeURIComponent(bssid)}?limit=30`);
  const history = await res.json();

  const ctx = document.getElementById("signalChart");
  const labels = history.map(h => h.timestamp.split(" ")[1] || h.timestamp);
  const values = history.map(h => h.signal_dbm);

  if (signalChartInstance) signalChartInstance.destroy();
  signalChartInstance = new Chart(ctx, {
    type: "line",
    data: {
      labels,
      datasets: [{
        label: "Signal (dBm)",
        data: values,
        borderColor: "#0d6efd",
        backgroundColor: "#0d6efd33",
        tension: 0.3,
        fill: true,
      }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: chartTextColor() }, grid: { color: chartGridColor() } },
        y: { ticks: { color: chartTextColor() }, grid: { color: chartGridColor() } },
      },
    },
  });
}

function securityBadge(security) {
  return `<span class="badge badge-security-${security}">${security}</span>`;
}

function renderTable() {
  const search = document.getElementById("searchInput").value.toLowerCase();
  const securityFilter = document.getElementById("securityFilter").value;
  const sortBy = document.getElementById("sortSelect").value;

  let rows = allAccessPoints.filter(ap => {
    const matchesSearch = !search || [ap.ssid, ap.bssid, ap.vendor, ap.security]
      .some(field => (field || "").toLowerCase().includes(search));
    const matchesSecurity = !securityFilter || ap.security === securityFilter;
    return matchesSearch && matchesSecurity;
  });

  const [field, direction] = sortBy.split("_");
  rows.sort((a, b) => {
    let av, bv;
    if (field === "signal") { av = a.signal_dbm; bv = b.signal_dbm; }
    else if (field === "ssid") { av = (a.ssid || "").toLowerCase(); bv = (b.ssid || "").toLowerCase(); }
    else if (field === "channel") { av = a.channel; bv = b.channel; }
    else if (field === "vendor") { av = (a.vendor || "").toLowerCase(); bv = (b.vendor || "").toLowerCase(); }
    if (av < bv) return direction === "asc" ? -1 : 1;
    if (av > bv) return direction === "asc" ? 1 : -1;
    return 0;
  });

  const tbody = document.getElementById("networksTableBody");
  if (rows.length === 0) {
    tbody.innerHTML = '<tr><td colspan="7" class="text-center text-muted py-4">Aucun réseau ne correspond aux filtres.</td></tr>';
    return;
  }

  tbody.innerHTML = rows.map(ap => `
    <tr>
      <td>${ap.hidden ? '<span class="text-muted">&lt;Hidden&gt;</span>' : ap.ssid}</td>
      <td><code>${ap.bssid}</code></td>
      <td>${ap.channel}</td>
      <td>${ap.frequency_mhz} MHz</td>
      <td>${ap.signal_dbm} dBm (${ap.signal_quality_percent}%)</td>
      <td>${securityBadge(ap.security)}</td>
      <td>${ap.vendor}</td>
    </tr>
  `).join("");
}

document.getElementById("searchInput")?.addEventListener("input", renderTable);
document.getElementById("securityFilter")?.addEventListener("change", renderTable);
document.getElementById("sortSelect")?.addEventListener("change", renderTable);
document.addEventListener("wifi-scan-complete", loadDashboard);
document.addEventListener("DOMContentLoaded", loadDashboard);
