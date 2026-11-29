"""
database.py
-----------
SQLite persistence layer for the Wi-Fi Network Analyzer & Monitoring
Platform. Stores scan history, per-scan access points, notification
events, and application configuration.

This module underpins nearly every enterprise feature added on top of
the original CLI scanner: scan history dashboards, comparisons,
scheduled scans, notifications, and the REST API.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from scanner.parser import AccessPoint
from scanner.utils import current_timestamp

logger = logging.getLogger("wifi_scanner")

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "reports" / "wifi_scanner.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    network_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS access_points (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    ssid TEXT NOT NULL,
    bssid TEXT NOT NULL,
    channel INTEGER NOT NULL,
    frequency_mhz INTEGER NOT NULL,
    signal_dbm INTEGER NOT NULL,
    signal_quality_percent INTEGER NOT NULL,
    security TEXT NOT NULL,
    encryption TEXT NOT NULL,
    hidden INTEGER NOT NULL,
    vendor TEXT NOT NULL,
    latitude REAL,
    longitude REAL
);

CREATE INDEX IF NOT EXISTS idx_access_points_scan_id ON access_points(scan_id);
CREATE INDEX IF NOT EXISTS idx_access_points_bssid ON access_points(bssid);

CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT NOT NULL,
    read INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS config (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

DEFAULT_CONFIG = {
    "scan_interval_minutes": "0",  # 0 = disabled
    "export_folder": "reports",
    "theme": "dark",
    "language": "fr",
    "api_enabled": "true",
}


class Database:
    """Thin, dependency-free SQLite wrapper for the platform's data."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA)
            for key, value in DEFAULT_CONFIG.items():
                conn.execute(
                    "INSERT OR IGNORE INTO config (key, value) VALUES (?, ?)",
                    (key, value),
                )
        logger.debug("Database schema initialized at %s", self.db_path)

    # ------------------------------------------------------------------
    # Scans
    # ------------------------------------------------------------------
    def save_scan(self, access_points: list[AccessPoint]) -> int:
        """
        Persist a completed scan and its access points.

        Returns:
            The new scan's database id.
        """
        timestamp = current_timestamp()
        with self._connect() as conn:
            cursor = conn.execute(
                "INSERT INTO scans (timestamp, network_count) VALUES (?, ?)",
                (timestamp, len(access_points)),
            )
            scan_id = cursor.lastrowid

            conn.executemany(
                """
                INSERT INTO access_points
                    (scan_id, ssid, bssid, channel, frequency_mhz, signal_dbm,
                     signal_quality_percent, security, encryption, hidden,
                     vendor, latitude, longitude)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        scan_id,
                        ap.ssid,
                        ap.bssid,
                        ap.channel,
                        ap.frequency_mhz,
                        ap.signal_dbm,
                        ap.signal_quality_percent,
                        ap.security,
                        ap.encryption,
                        int(ap.hidden),
                        ap.vendor,
                        ap.latitude,
                        ap.longitude,
                    )
                    for ap in access_points
                ],
            )
        logger.info("Saved scan #%d with %d networks.", scan_id, len(access_points))
        return scan_id

    def get_scan_history(self, limit: int = 50) -> list[dict]:
        """Return the most recent scans (metadata only), newest first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(row) for row in rows]

    def get_access_points(self, scan_id: int) -> list[AccessPoint]:
        """Return the access points recorded for a given scan id."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM access_points WHERE scan_id = ?", (scan_id,)
            ).fetchall()
        return [_row_to_access_point(row) for row in rows]

    def get_latest_scan_id(self) -> int | None:
        """Return the id of the most recent scan, or None if no scans exist."""
        with self._connect() as conn:
            row = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 1").fetchone()
        return row["id"] if row else None

    def get_latest_access_points(self) -> list[AccessPoint]:
        """Return the access points from the most recent scan."""
        scan_id = self.get_latest_scan_id()
        if scan_id is None:
            return []
        return self.get_access_points(scan_id)

    def get_previous_access_points(self) -> list[AccessPoint]:
        """Return the access points from the second-most-recent scan (for comparisons)."""
        with self._connect() as conn:
            rows = conn.execute("SELECT id FROM scans ORDER BY id DESC LIMIT 2").fetchall()
        if len(rows) < 2:
            return []
        return self.get_access_points(rows[1]["id"])

    def get_signal_history(self, bssid: str, limit: int = 50) -> list[dict]:
        """Return historical signal readings for one BSSID, oldest first."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT s.timestamp, ap.signal_dbm, ap.signal_quality_percent
                FROM access_points ap
                JOIN scans s ON s.id = ap.scan_id
                WHERE ap.bssid = ?
                ORDER BY s.id DESC
                LIMIT ?
                """,
                (bssid, limit),
            ).fetchall()
        return list(reversed([dict(row) for row in rows]))

    def get_network_count_history(self, limit: int = 50) -> list[dict]:
        """Return (timestamp, network_count) for the last N scans, oldest first."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT timestamp, network_count FROM scans ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return list(reversed([dict(row) for row in rows]))

    # ------------------------------------------------------------------
    # Notifications
    # ------------------------------------------------------------------
    def add_notification(self, notification_type: str, severity: str, message: str) -> None:
        """Persist a notification event (new/missing network, changes, etc.)."""
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO notifications (timestamp, type, severity, message) VALUES (?, ?, ?, ?)",
                (current_timestamp(), notification_type, severity, message),
            )

    def get_notifications(self, limit: int = 50, unread_only: bool = False) -> list[dict]:
        """Return recent notifications, newest first."""
        query = "SELECT * FROM notifications"
        if unread_only:
            query += " WHERE read = 0"
        query += " ORDER BY id DESC LIMIT ?"
        with self._connect() as conn:
            rows = conn.execute(query, (limit,)).fetchall()
        return [dict(row) for row in rows]

    def mark_notifications_read(self) -> None:
        """Mark all notifications as read."""
        with self._connect() as conn:
            conn.execute("UPDATE notifications SET read = 1")

    # ------------------------------------------------------------------
    # Configuration
    # ------------------------------------------------------------------
    def get_config(self) -> dict:
        """Return the full configuration as a dictionary."""
        with self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM config").fetchall()
        return {row["key"]: row["value"] for row in rows}

    def set_config(self, updates: dict) -> None:
        """Update one or more configuration values."""
        with self._connect() as conn:
            conn.executemany(
                "INSERT INTO config (key, value) VALUES (?, ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                list(updates.items()),
            )
        logger.info("Configuration updated: %s", json.dumps(updates))


def _row_to_access_point(row: sqlite3.Row) -> AccessPoint:
    """Convert a SQLite row into an AccessPoint instance."""
    return AccessPoint(
        ssid=row["ssid"],
        bssid=row["bssid"],
        channel=row["channel"],
        frequency_mhz=row["frequency_mhz"],
        signal_dbm=row["signal_dbm"],
        security=row["security"],
        encryption=row["encryption"],
        hidden=bool(row["hidden"]),
        vendor=row["vendor"],
        latitude=row["latitude"],
        longitude=row["longitude"],
    )
