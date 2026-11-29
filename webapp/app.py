"""
app.py
-------
Flask application factory for the Wi-Fi Network Analyzer & Monitoring
Platform. Wires together the database, scanner, scheduler, dashboard
views, and REST API into a single deployable web application.
"""

from __future__ import annotations

import logging
from pathlib import Path

from flask import Flask

from scanner.scanner import WifiScanner
from scanner.utils import setup_logging
from webapp.database import Database
from webapp.scheduler import ScanScheduler

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"
GENERATED_REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports_output"


def create_app(demo: bool = True, interface: str | None = None) -> Flask:
    """
    Build and configure the Flask application.

    Args:
        demo: If True, the underlying scanner uses simulated demo data
              (useful for machines with no Wi-Fi hardware, or for a
              live public-facing demo of the dashboard).
        interface: Optional wireless interface name (Linux only).

    Returns:
        A configured Flask app instance, ready to run or test.
    """
    setup_logging(verbose=False)
    logger = logging.getLogger("wifi_scanner")

    app = Flask(__name__)
    app.config["JSON_SORT_KEYS"] = False

    GENERATED_REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    db = Database()
    scanner = WifiScanner(interface=interface, demo=demo)
    scheduler = ScanScheduler(db, scanner)

    # Restore previously configured scan interval, if any
    saved_interval = int(db.get_config().get("scan_interval_minutes", "0"))
    if saved_interval:
        scheduler.set_interval(saved_interval)

    app.extensions["db"] = db
    app.extensions["scanner"] = scanner
    app.extensions["scheduler"] = scheduler

    from webapp.api import api_bp
    from webapp.views import views_bp

    app.register_blueprint(views_bp)
    app.register_blueprint(api_bp, url_prefix="/api")

    logger.info("Wi-Fi Network Analyzer web app initialized (demo=%s).", demo)
    return app
