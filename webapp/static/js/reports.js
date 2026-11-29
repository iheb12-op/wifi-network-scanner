/**
 * reports.js
 * -----------
 * Loads security and health recommendations onto the Reports page.
 * PDF/HTML downloads are plain links to the REST API and need no JS.
 */

async function loadRecommendations() {
  const res = await fetch("/api/scan/latest");
  const data = await res.json();

  const secList = document.getElementById("securityRecommendations");
  const healthList = document.getElementById("healthRecommendations");

  secList.innerHTML = (data.security.recommendations || [])
    .map(r => `<li>${r}</li>`).join("") || '<li class="text-muted">Aucune donnée.</li>';

  healthList.innerHTML = (data.health.recommendations || [])
    .map(r => `<li>${r}</li>`).join("") || '<li class="text-muted">Aucune donnée.</li>';
}

document.addEventListener("wifi-scan-complete", loadRecommendations);
document.addEventListener("DOMContentLoaded", loadRecommendations);
