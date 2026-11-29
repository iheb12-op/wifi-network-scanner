"""
api.py
-------
REST API blueprint for the Wi-Fi Network Analyzer & Monitoring
Platform. Exposes scan history, statistics, vendors, security,
channels, duplicates, rogue warnings, comparisons, health score,
notifications, configuration, report generation, and live scanning.

All endpoints return JSON. Errors return {"error": "..."} with an
appropriate HTTP status code.
"""

from __future__ import annotations

from pathlib import Path

from flask import Blueprint, current_app, jsonify, request, send_file

from analytics.scan_comparator import compare_scans
from webapp.analysis_bundle import build_analysis_bundle
from webapp.app import GENERATED_REPORTS_DIR
from webapp.notifications import generate_notifications
from webapp.reports.html_report import generate_html_report
from webapp.reports.pdf_report import generate_pdf_report
from webapp.scheduler import ALLOWED_INTERVALS

api_bp = Blueprint("api", __name__)


def _db():
    return current_app.extensions["db"]


def _scanner():
    return current_app.extensions["scanner"]


def _scheduler():
    return current_app.extensions["scheduler"]


# ----------------------------------------------------------------------
# Live scanning
# ----------------------------------------------------------------------
@api_bp.route("/scan", methods=["POST"])
def trigger_scan():
    """Run a new scan immediately, persist it, and return the full analysis."""
    db = _db()
    previous = db.get_latest_access_points()
    access_points = _scanner().scan()
    db.save_scan(access_points)
    generate_notifications(db, previous, access_points)

    bundle = build_analysis_bundle(access_points, previous)
    return jsonify(bundle.to_dict())


@api_bp.route("/scan/latest", methods=["GET"])
def latest_scan():
    """Return the most recent saved scan with full analysis (no new scan triggered)."""
    db = _db()
    access_points = db.get_latest_access_points()
    previous = db.get_previous_access_points()
    bundle = build_analysis_bundle(access_points, previous)
    return jsonify(bundle.to_dict())


# ----------------------------------------------------------------------
# Scan history
# ----------------------------------------------------------------------
@api_bp.route("/scans", methods=["GET"])
def scan_history():
    """Return scan history metadata (id, timestamp, network_count)."""
    limit = request.args.get("limit", default=50, type=int)
    return jsonify(_db().get_scan_history(limit=limit))


@api_bp.route("/scans/<int:scan_id>", methods=["GET"])
def scan_detail(scan_id: int):
    """Return the full analysis for a specific historical scan."""
    access_points = _db().get_access_points(scan_id)
    if not access_points:
        return jsonify({"error": f"Scan {scan_id} not found or empty."}), 404
    bundle = build_analysis_bundle(access_points)
    return jsonify(bundle.to_dict())


@api_bp.route("/scans/network-count-history", methods=["GET"])
def network_count_history():
    """Return (timestamp, network_count) series for scan-history charts."""
    limit = request.args.get("limit", default=50, type=int)
    return jsonify(_db().get_network_count_history(limit=limit))


@api_bp.route("/signal-history/<bssid>", methods=["GET"])
def signal_history(bssid: str):
    """Return historical signal readings for one access point (live monitoring chart)."""
    limit = request.args.get("limit", default=50, type=int)
    return jsonify(_db().get_signal_history(bssid, limit=limit))


# ----------------------------------------------------------------------
# Individual analytics endpoints
# ----------------------------------------------------------------------
@api_bp.route("/stats", methods=["GET"])
def stats():
    bundle = build_analysis_bundle(_db().get_latest_access_points())
    return jsonify(bundle.stats.to_dict())


@api_bp.route("/vendors", methods=["GET"])
def vendors():
    bundle = build_analysis_bundle(_db().get_latest_access_points())
    return jsonify(bundle.vendors.to_dict())


@api_bp.route("/security", methods=["GET"])
def security():
    bundle = build_analysis_bundle(_db().get_latest_access_points())
    return jsonify(bundle.security.to_dict())


@api_bp.route("/channels", methods=["GET"])
def channels():
    bundle = build_analysis_bundle(_db().get_latest_access_points())
    return jsonify(bundle.channels.to_dict())


@api_bp.route("/duplicates", methods=["GET"])
def duplicates():
    bundle = build_analysis_bundle(_db().get_latest_access_points())
    return jsonify([d.to_dict() for d in bundle.duplicates])


@api_bp.route("/rogue-warnings", methods=["GET"])
def rogue_warnings():
    db = _db()
    bundle = build_analysis_bundle(db.get_latest_access_points(), db.get_previous_access_points())
    return jsonify([w.to_dict() for w in bundle.rogue_warnings])


@api_bp.route("/health", methods=["GET"])
def health():
    bundle = build_analysis_bundle(_db().get_latest_access_points())
    return jsonify(bundle.health.to_dict())


# ----------------------------------------------------------------------
# Scan comparison
# ----------------------------------------------------------------------
@api_bp.route("/compare", methods=["GET"])
def compare():
    """
    Compare two scans by id via ?old=<scan_id>&new=<scan_id>.
    If omitted, compares the two most recent scans.
    """
    db = _db()
    old_id = request.args.get("old", type=int)
    new_id = request.args.get("new", type=int)

    if old_id and new_id:
        old_aps = db.get_access_points(old_id)
        new_aps = db.get_access_points(new_id)
    else:
        old_aps = db.get_previous_access_points()
        new_aps = db.get_latest_access_points()

    comparison = compare_scans(old_aps, new_aps)
    return jsonify(comparison.to_dict())


# ----------------------------------------------------------------------
# Notifications
# ----------------------------------------------------------------------
@api_bp.route("/notifications", methods=["GET"])
def notifications():
    limit = request.args.get("limit", default=50, type=int)
    unread_only = request.args.get("unread_only", default="false") == "true"
    return jsonify(_db().get_notifications(limit=limit, unread_only=unread_only))


@api_bp.route("/notifications/mark-read", methods=["POST"])
def mark_notifications_read():
    _db().mark_notifications_read()
    return jsonify({"status": "ok"})


# ----------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------
@api_bp.route("/config", methods=["GET"])
def get_config():
    return jsonify(_db().get_config())


@api_bp.route("/config", methods=["POST"])
def update_config():
    updates = request.get_json(force=True, silent=True) or {}
    if not updates:
        return jsonify({"error": "No configuration values provided."}), 400

    if "scan_interval_minutes" in updates:
        try:
            minutes = int(updates["scan_interval_minutes"])
            _scheduler().set_interval(minutes)
        except ValueError:
            return jsonify(
                {"error": f"scan_interval_minutes must be one of {ALLOWED_INTERVALS}."}
            ), 400

    _db().set_config({k: str(v) for k, v in updates.items()})
    return jsonify(_db().get_config())


# ----------------------------------------------------------------------
# Report generation & download
# ----------------------------------------------------------------------
@api_bp.route("/reports/pdf", methods=["GET"])
def download_pdf_report():
    db = _db()
    access_points = db.get_latest_access_points()
    if not access_points:
        return jsonify({"error": "No scan data available. Run a scan first."}), 404

    bundle = build_analysis_bundle(access_points, db.get_previous_access_points())
    output_path = Path(GENERATED_REPORTS_DIR) / "wifi_report.pdf"
    generate_pdf_report(
        bundle.access_points, bundle.stats, bundle.security,
        bundle.vendors, bundle.channels, bundle.health, output_path,
    )
    return send_file(output_path, as_attachment=True, download_name="wifi_scan_report.pdf")


@api_bp.route("/reports/html", methods=["GET"])
def download_html_report():
    db = _db()
    access_points = db.get_latest_access_points()
    if not access_points:
        return jsonify({"error": "No scan data available. Run a scan first."}), 404

    bundle = build_analysis_bundle(access_points, db.get_previous_access_points())
    output_path = Path(GENERATED_REPORTS_DIR) / "wifi_report.html"
    generate_html_report(
        bundle.access_points, bundle.stats, bundle.security,
        bundle.vendors, bundle.channels, bundle.health, output_path,
    )
    return send_file(output_path, as_attachment=True, download_name="wifi_scan_report.html")


# ----------------------------------------------------------------------
# Wi-Fi Map (GPS data, when available)
# ----------------------------------------------------------------------
@api_bp.route("/map", methods=["GET"])
def wifi_map():
    """
    Generate an interactive Folium map of access points that have GPS
    coordinates attached. Returns an error if none have GPS data
    (the CLI/desktop scanner does not capture GPS by default).
    """
    import folium

    access_points = _db().get_latest_access_points()
    geo_points = [ap for ap in access_points if ap.latitude is not None and ap.longitude is not None]

    if not geo_points:
        return jsonify(
            {"error": "No GPS-tagged access points available. Attach latitude/longitude to enable the map."}
        ), 404

    center = [geo_points[0].latitude, geo_points[0].longitude]
    fmap = folium.Map(location=center, zoom_start=16)
    for ap in geo_points:
        folium.Marker(
            location=[ap.latitude, ap.longitude],
            popup=f"{ap.ssid or '<Hidden>'} ({ap.bssid})<br>{ap.security}, {ap.signal_dbm} dBm",
            icon=folium.Icon(color="blue" if not ap.is_open else "red"),
        ).add_to(fmap)

    output_path = Path(GENERATED_REPORTS_DIR) / "wifi_map.html"
    fmap.save(str(output_path))
    return send_file(output_path)
