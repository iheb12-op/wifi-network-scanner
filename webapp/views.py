"""
views.py
---------
Dashboard page routes (server-rendered shells; data is loaded
client-side via the REST API for live updates without full page
reloads).
"""

from __future__ import annotations

from flask import Blueprint, render_template

views_bp = Blueprint("views", __name__)


@views_bp.route("/")
def dashboard():
    """Main dashboard: cards, charts, live table, notifications."""
    return render_template("dashboard.html", active_page="dashboard")


@views_bp.route("/history")
def history():
    """Scan history dashboard: timeline, evolution charts, comparison."""
    return render_template("history.html", active_page="history")


@views_bp.route("/reports")
def reports():
    """Report generation page: PDF/HTML download, security & health reports."""
    return render_template("reports.html", active_page="reports")


@views_bp.route("/map")
def map_page():
    """Interactive Wi-Fi map page (Folium, when GPS data is available)."""
    return render_template("map.html", active_page="map")


@views_bp.route("/config")
def config_page():
    """Configuration panel: scan interval, export folder, theme, language."""
    return render_template("config.html", active_page="config")
