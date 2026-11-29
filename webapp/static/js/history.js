/**
 * history.js
 * -----------
 * Powers the Scan History Dashboard: network-count evolution chart,
 * scan timeline table, and two-scan comparison (new/missing networks,
 * signal/channel/security changes).
 */

let evolutionChartInstance;

function chartTextColor() {
  return getComputedStyle(document.documentElement).getPropertyValue("--bs-body-color") || "#e8e8ea";
}
function chartGridColor() {
  return getComputedStyle(document.documentElement).getPropertyValue("--bs-border-color") || "#333";
}

async function loadEvolutionChart() {
  const res = await fetch("/api/scans/network-count-history?limit=30");
  const history = await res.json();

  const ctx = document.getElementById("evolutionChart");
  const labels = history.map(h => h.timestamp);
  const values = history.map(h => h.network_count);

  if (evolutionChartInstance) evolutionChartInstance.destroy();
  evolutionChartInstance = new Chart(ctx, {
    type: "line",
    data: {
      labels,
      datasets: [{
        label: "Réseaux détectés",
        data: values,
        borderColor: "#0d6efd",
        backgroundColor: "#0d6efd33",
        fill: true,
        tension: 0.3,
      }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: chartTextColor() }, grid: { color: chartGridColor() } },
        y: { ticks: { color: chartTextColor() }, grid: { color: chartGridColor() }, beginAtZero: true },
      },
    },
  });
}

async function loadScanHistory() {
  const res = await fetch("/api/scans?limit=30");
  const scans = await res.json();

  const tbody = document.getElementById("scanHistoryBody");
  if (scans.length === 0) {
    tbody.innerHTML = '<tr><td colspan="3" class="text-center text-muted py-3">Aucun scan enregistré.</td></tr>';
    return;
  }

  tbody.innerHTML = scans.map(s => `
    <tr>
      <td><i class="bi bi-wifi text-primary"></i></td>
      <td>${s.timestamp}</td>
      <td>${s.network_count}</td>
    </tr>
  `).join("");

  const oldSelect = document.getElementById("scanOldSelect");
  const newSelect = document.getElementById("scanNewSelect");
  const options = scans.map(s => `<option value="${s.id}">#${s.id} — ${s.timestamp} (${s.network_count})</option>`).join("");
  oldSelect.innerHTML = options;
  newSelect.innerHTML = options;
  if (scans.length >= 2) {
    oldSelect.selectedIndex = 1;
    newSelect.selectedIndex = 0;
  }
}

async function compareScans() {
  const oldId = document.getElementById("scanOldSelect").value;
  const newId = document.getElementById("scanNewSelect").value;
  const resultDiv = document.getElementById("comparisonResult");

  if (!oldId || !newId) return;

  resultDiv.innerHTML = '<div class="text-muted small">Comparaison en cours...</div>';
  const res = await fetch(`/api/compare?old=${oldId}&new=${newId}`);
  const data = await res.json();

  let html = "";

  if (data.new_networks.length) {
    html += `<div class="mb-2"><strong class="text-success">+ ${data.new_networks.length} nouveau(x)</strong>
      <ul class="small mb-0">${data.new_networks.map(n => `<li>${n.ssid || "<Hidden>"} (${n.bssid})</li>`).join("")}</ul></div>`;
  }
  if (data.missing_networks.length) {
    html += `<div class="mb-2"><strong class="text-danger">- ${data.missing_networks.length} disparu(s)</strong>
      <ul class="small mb-0">${data.missing_networks.map(n => `<li>${n.ssid || "<Hidden>"} (${n.bssid})</li>`).join("")}</ul></div>`;
  }
  if (data.signal_changes.length) {
    html += `<div class="mb-2"><strong>${data.signal_changes.length} changement(s) de signal</strong>
      <ul class="small mb-0">${data.signal_changes.map(c => `<li>${c.ssid}: ${c.old_signal_dbm} → ${c.new_signal_dbm} dBm</li>`).join("")}</ul></div>`;
  }
  if (data.channel_changes.length) {
    html += `<div class="mb-2"><strong>${data.channel_changes.length} changement(s) de canal</strong>
      <ul class="small mb-0">${data.channel_changes.map(c => `<li>${c.ssid}: Ch ${c.old_value} → Ch ${c.new_value}</li>`).join("")}</ul></div>`;
  }
  if (data.security_changes.length) {
    html += `<div class="mb-2"><strong class="text-warning">${data.security_changes.length} changement(s) de sécurité</strong>
      <ul class="small mb-0">${data.security_changes.map(c => `<li>${c.ssid}: ${c.old_value} → ${c.new_value}</li>`).join("")}</ul></div>`;
  }

  if (!html) {
    html = '<div class="text-muted small">Aucune différence significative entre ces deux scans.</div>';
  }

  resultDiv.innerHTML = html;
}

document.getElementById("compareBtn")?.addEventListener("click", compareScans);
document.addEventListener("wifi-scan-complete", () => { loadEvolutionChart(); loadScanHistory(); });
document.addEventListener("DOMContentLoaded", () => { loadEvolutionChart(); loadScanHistory(); });
