/**
 * common.js
 * ----------
 * Shared behavior across every dashboard page: dark/light theme
 * toggle, the "Scan Now" button, and the notifications bell polling.
 */

const THEME_KEY = "wifi_analyzer_theme";

function applyTheme(theme) {
  document.documentElement.setAttribute("data-bs-theme", theme);
  const icon = document.querySelector("#themeToggle i");
  if (icon) {
    icon.className = theme === "dark" ? "bi bi-moon-stars" : "bi bi-sun";
  }
}

function initTheme() {
  const saved = localStorage.getItem(THEME_KEY) || "dark";
  applyTheme(saved);

  const btn = document.getElementById("themeToggle");
  if (btn) {
    btn.addEventListener("click", () => {
      const current = document.documentElement.getAttribute("data-bs-theme");
      const next = current === "dark" ? "light" : "dark";
      localStorage.setItem(THEME_KEY, next);
      applyTheme(next);
    });
  }
}

function initScanButton() {
  const btn = document.getElementById("scanNowBtn");
  if (!btn) return;

  btn.addEventListener("click", async () => {
    const originalHtml = btn.innerHTML;
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner-border spinner-border-sm"></span> Scan en cours...';
    try {
      await fetch("/api/scan", { method: "POST" });
      await refreshNotifications();
      document.dispatchEvent(new CustomEvent("wifi-scan-complete"));
    } catch (err) {
      console.error("Scan failed:", err);
    } finally {
      btn.disabled = false;
      btn.innerHTML = originalHtml;
    }
  });
}

function severityClass(severity) {
  return "severity-" + (severity || "info").toLowerCase();
}

async function refreshNotifications() {
  const list = document.getElementById("notifList");
  const badge = document.getElementById("notifBadge");
  if (!list) return;

  try {
    const res = await fetch("/api/notifications?limit=20");
    const notifications = await res.json();

    const unread = notifications.filter(n => !n.read).length;
    if (badge) {
      if (unread > 0) {
        badge.textContent = unread;
        badge.classList.remove("d-none");
      } else {
        badge.classList.add("d-none");
      }
    }

    if (notifications.length === 0) {
      list.innerHTML = '<div class="text-muted small px-2 py-3 text-center">Aucune notification</div>';
      return;
    }

    list.innerHTML = notifications.map(n => `
      <div class="notif-item">
        <span class="severity-dot ${severityClass(n.severity)}"></span>
        <strong class="text-capitalize">${n.type.replaceAll('_', ' ')}</strong>
        <div class="text-muted">${n.message}</div>
        <div class="text-muted" style="font-size: 0.7rem;">${n.timestamp}</div>
      </div>
    `).join("");
  } catch (err) {
    console.error("Failed to load notifications:", err);
  }
}

function initNotifications() {
  const dropdown = document.getElementById("notifBtn");
  if (dropdown) {
    dropdown.addEventListener("click", async () => {
      await fetch("/api/notifications/mark-read", { method: "POST" });
    });
  }
  refreshNotifications();
  setInterval(refreshNotifications, 15000);
}

document.addEventListener("DOMContentLoaded", () => {
  initTheme();
  initScanButton();
  initNotifications();
});
