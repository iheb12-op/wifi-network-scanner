"""
notifications.py
------------------
Bridges scan_comparator / rogue_ap_detector output into persisted
notification events: new networks, disappeared networks, significant
signal changes, and security-type changes. Called automatically after
every scan (manual or scheduled).
"""

from __future__ import annotations

import logging

from analytics.rogue_ap_detector import detect_rogue_aps
from analytics.scan_comparator import compare_scans
from scanner.parser import AccessPoint
from webapp.database import Database

logger = logging.getLogger("wifi_scanner")


def generate_notifications(
    db: Database,
    previous_access_points: list[AccessPoint],
    new_access_points: list[AccessPoint],
) -> int:
    """
    Compare two consecutive scans and persist notification events for
    anything noteworthy: new networks, missing networks, signal swings,
    security changes, and rogue AP heuristic warnings.

    Args:
        db: The Database instance to write notifications to.
        previous_access_points: The previous scan's access points
            (empty list if this is the first scan).
        new_access_points: The just-completed scan's access points.

    Returns:
        The number of notifications created.
    """
    count = 0

    if not previous_access_points:
        db.add_notification(
            "scan_complete", "info",
            f"First scan completed: {len(new_access_points)} network(s) found.",
        )
        return 1

    comparison = compare_scans(previous_access_points, new_access_points)

    for ap in comparison.new_networks:
        db.add_notification(
            "new_network", "info",
            f"New network detected: '{ap.ssid or '<Hidden Network>'}' ({ap.bssid}).",
        )
        count += 1

    for ap in comparison.missing_networks:
        db.add_notification(
            "network_disappeared", "warning",
            f"Network no longer visible: '{ap.ssid or '<Hidden Network>'}' ({ap.bssid}).",
        )
        count += 1

    for change in comparison.signal_changes:
        direction = "improved" if change.delta_dbm > 0 else "weakened"
        db.add_notification(
            "signal_change", "info",
            f"Signal {direction} for '{change.ssid}' ({change.bssid}): "
            f"{change.old_signal_dbm} dBm -> {change.new_signal_dbm} dBm.",
        )
        count += 1

    for change in comparison.security_changes:
        db.add_notification(
            "security_change", "warning",
            f"Security type changed for '{change.ssid}' ({change.bssid}): "
            f"{change.old_value} -> {change.new_value}.",
        )
        count += 1

    for warning in detect_rogue_aps(new_access_points, previous_access_points):
        db.add_notification(
            "rogue_ap_warning", warning.severity,
            f"[{warning.reason}] {warning.details}",
        )
        count += 1

    logger.info("Generated %d notification(s) from scan comparison.", count)
    return count
