"""
exporter.py
-----------
Handles exporting scan results to CSV and JSON, and maintaining a
persistent scan history log (JSON Lines format) for later review.
"""

from __future__ import annotations

import csv
import json
import logging
from pathlib import Path

from scanner.parser import AccessPoint
from scanner.statistics import ScanStatistics
from scanner.utils import current_date_for_filename, current_timestamp

logger = logging.getLogger("wifi_scanner")

REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"
HISTORY_FILE = REPORTS_DIR / "scan_history.jsonl"

CSV_FIELDS = [
    "ssid",
    "bssid",
    "channel",
    "frequency_mhz",
    "signal_dbm",
    "signal_quality_percent",
    "security",
    "encryption",
    "hidden",
    "vendor",
    "latitude",
    "longitude",
]


def _ensure_reports_dir() -> None:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def export_to_csv(access_points: list[AccessPoint], filename: str | None = None) -> Path:
    """
    Export scan results to a CSV file under reports/.

    Args:
        access_points: List of AccessPoint objects to export.
        filename: Optional custom filename; auto-generated if omitted.

    Returns:
        The Path to the written CSV file.
    """
    _ensure_reports_dir()
    filename = filename or f"scan_{current_date_for_filename()}.csv"
    filepath = REPORTS_DIR / filename

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for ap in access_points:
            writer.writerow(ap.to_dict())

    logger.info("Exported %d networks to CSV: %s", len(access_points), filepath)
    return filepath


def export_to_json(access_points: list[AccessPoint], filename: str | None = None) -> Path:
    """
    Export scan results to a JSON file under reports/.

    Args:
        access_points: List of AccessPoint objects to export.
        filename: Optional custom filename; auto-generated if omitted.

    Returns:
        The Path to the written JSON file.
    """
    _ensure_reports_dir()
    filename = filename or f"scan_{current_date_for_filename()}.json"
    filepath = REPORTS_DIR / filename

    payload = {
        "timestamp": current_timestamp(),
        "network_count": len(access_points),
        "networks": [ap.to_dict() for ap in access_points],
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)

    logger.info("Exported %d networks to JSON: %s", len(access_points), filepath)
    return filepath


def export_summary_report(stats: ScanStatistics, filename: str | None = None) -> Path:
    """
    Generate a human-readable text summary report from scan statistics.

    Args:
        stats: A ScanStatistics object from statistics.compute_statistics().
        filename: Optional custom filename; auto-generated if omitted.

    Returns:
        The Path to the written report file.
    """
    _ensure_reports_dir()
    filename = filename or f"report_{current_date_for_filename()}.txt"
    filepath = REPORTS_DIR / filename

    lines = [
        "=" * 50,
        " Wi-Fi Network Scan Report",
        "=" * 50,
        f"Date/Time:          {stats.timestamp}",
        f"Total Networks:     {stats.total_networks}",
        f"Open Networks:      {stats.open_networks}",
        f"Hidden Networks:    {stats.hidden_networks}",
        f"Strongest Signal:   {stats.strongest_signal} dBm",
        f"Weakest Signal:     {stats.weakest_signal} dBm",
        "",
        "Channel Usage:",
    ]
    for channel, count in stats.channel_distribution.items():
        lines.append(f"  Channel {channel:>3}: {'#' * count} ({count})")

    lines.append("")
    lines.append("Security Type Distribution:")
    for sec_type, count in stats.security_distribution.items():
        lines.append(f"  {sec_type:<10}: {count}")

    lines.append("")
    lines.append("Top Networks by Signal Strength:")
    for i, ap in enumerate(stats.top_networks, start=1):
        name = ap.ssid if ap.ssid else "<Hidden Network>"
        lines.append(
            f"  {i:>2}. {name:<25} {ap.bssid}  {ap.signal_dbm} dBm  {ap.security}"
        )

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    logger.info("Summary report written to: %s", filepath)
    return filepath


def append_to_history(access_points: list[AccessPoint], stats: ScanStatistics) -> None:
    """
    Append a scan's summary to the persistent history log
    (reports/scan_history.jsonl), one JSON object per line.

    Args:
        access_points: The list of access points from this scan.
        stats: The computed ScanStatistics for this scan.
    """
    _ensure_reports_dir()
    entry = {
        "timestamp": current_timestamp(),
        "network_count": len(access_points),
        "statistics": stats.to_dict(),
    }
    with open(HISTORY_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

    logger.debug("Appended scan to history log: %s", HISTORY_FILE)


def load_history() -> list[dict]:
    """
    Load all previous scan history entries.

    Returns:
        A list of dictionaries, one per historical scan (may be empty
        if no history file exists yet).
    """
    if not HISTORY_FILE.exists():
        return []

    entries = []
    with open(HISTORY_FILE, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line:
                entries.append(json.loads(line))
    return entries
