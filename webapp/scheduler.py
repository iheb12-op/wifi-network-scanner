"""
scheduler.py
-------------
Manages automatic scheduled scans (every 1/5/10/30/60 minutes) using
APScheduler's BackgroundScheduler. Each scheduled scan is saved to the
database and compared against the previous scan to generate
notifications automatically.
"""

from __future__ import annotations

import logging

from apscheduler.schedulers.background import BackgroundScheduler

from scanner.scanner import WifiScanner
from webapp.database import Database
from webapp.notifications import generate_notifications

logger = logging.getLogger("wifi_scanner")

JOB_ID = "scheduled_wifi_scan"

# Allowed interval choices, in minutes (0 = disabled)
ALLOWED_INTERVALS = (0, 1, 5, 10, 30, 60)


class ScanScheduler:
    """Wraps APScheduler to run periodic scans and persist their results."""

    def __init__(self, db: Database, scanner: WifiScanner) -> None:
        self.db = db
        self.scanner = scanner
        self._scheduler = BackgroundScheduler()
        self._scheduler.start()
        self._current_interval = 0

    def _run_scheduled_scan(self) -> None:
        """Perform one scan, persist it, and generate notifications."""
        try:
            previous = self.db.get_latest_access_points()
            access_points = self.scanner.scan()
            self.db.save_scan(access_points)
            generate_notifications(self.db, previous, access_points)
            logger.info("Scheduled scan completed: %d networks found.", len(access_points))
        except Exception:
            logger.exception("Scheduled scan failed.")

    def set_interval(self, minutes: int) -> None:
        """
        Configure the automatic scan interval.

        Args:
            minutes: One of ALLOWED_INTERVALS. 0 disables scheduled scans.

        Raises:
            ValueError: If minutes is not an allowed interval.
        """
        if minutes not in ALLOWED_INTERVALS:
            raise ValueError(f"Interval must be one of {ALLOWED_INTERVALS} minutes.")

        if self._scheduler.get_job(JOB_ID):
            self._scheduler.remove_job(JOB_ID)

        self._current_interval = minutes
        self.db.set_config({"scan_interval_minutes": str(minutes)})

        if minutes > 0:
            self._scheduler.add_job(
                self._run_scheduled_scan,
                "interval",
                minutes=minutes,
                id=JOB_ID,
                replace_existing=True,
            )
            logger.info("Scheduled scans enabled every %d minute(s).", minutes)
        else:
            logger.info("Scheduled scans disabled.")

    def get_interval(self) -> int:
        """Return the currently configured interval in minutes (0 = disabled)."""
        return self._current_interval

    def shutdown(self) -> None:
        """Stop the background scheduler."""
        self._scheduler.shutdown(wait=False)
