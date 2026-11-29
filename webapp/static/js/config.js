/**
 * config.js
 * ----------
 * Loads current configuration into the form and saves updates back
 * to the database via the REST API (no code changes required).
 */

async function loadConfig() {
  const res = await fetch("/api/config");
  const config = await res.json();

  document.getElementById("scanIntervalSelect").value = config.scan_interval_minutes || "0";
  document.getElementById("exportFolderInput").value = config.export_folder || "reports";
  document.getElementById("languageSelect").value = config.language || "fr";
  document.getElementById("apiEnabledSelect").value = config.api_enabled || "true";
}

async function saveConfig(event) {
  event.preventDefault();
  const form = document.getElementById("configForm");
  const formData = new FormData(form);
  const payload = Object.fromEntries(formData.entries());

  const res = await fetch("/api/config", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });

  if (res.ok) {
    const msg = document.getElementById("savedMessage");
    msg.classList.remove("d-none");
    setTimeout(() => msg.classList.add("d-none"), 2000);
  } else {
    const err = await res.json();
    alert("Erreur: " + (err.error || "impossible d'enregistrer."));
  }
}

document.getElementById("configForm")?.addEventListener("submit", saveConfig);
document.addEventListener("DOMContentLoaded", loadConfig);
