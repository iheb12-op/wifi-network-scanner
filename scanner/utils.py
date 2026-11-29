"""
utils.py
--------
Shared utility functions: logging setup, signal quality conversion,
timestamp helpers, and platform detection.

This module is part of the Wi-Fi Network Scanner project.
Intended strictly for defensive, educational, and network-auditing use.
"""

from __future__ import annotations

import logging
import platform
from datetime import datetime
from pathlib import Path

LOG_DIR = Path(__file__).resolve().parent.parent / "reports"
LOG_FILE = LOG_DIR / "scanner.log"


def setup_logging(verbose: bool = False) -> logging.Logger:
    """
    Configure and return the application logger.

    Logs to both console (WARNING+ by default, DEBUG if verbose) and
    to reports/scanner.log (always DEBUG level) for auditing purposes.

    Args:
        verbose: If True, print DEBUG-level logs to the console too.

    Returns:
        A configured Logger instance named "wifi_scanner".
    """
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("wifi_scanner")
    logger.setLevel(logging.DEBUG)
    logger.handlers.clear()  # avoid duplicate handlers on re-init

    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setLevel(logging.DEBUG)
    file_formatter = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"
    )
    file_handler.setFormatter(file_formatter)

    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.DEBUG if verbose else logging.WARNING)
    console_formatter = logging.Formatter("%(levelname)s: %(message)s")
    console_handler.setFormatter(console_formatter)

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


def rssi_to_quality(rssi: int) -> int:
    """
    Convert an RSSI value (dBm) into a 0-100% signal quality score.

    Uses the common linear mapping where -50 dBm or higher is treated
    as 100% quality and -100 dBm or lower is treated as 0%.

    Args:
        rssi: Signal strength in dBm (typically a negative integer).

    Returns:
        An integer percentage between 0 and 100.
    """
    if rssi is None:
        return 0
    if rssi >= -50:
        return 100
    if rssi <= -100:
        return 0
    return int(2 * (rssi + 100))


def current_timestamp() -> str:
    """Return the current timestamp formatted as YYYY-MM-DD HH:MM:SS."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def current_date_for_filename() -> str:
    """Return the current timestamp formatted for safe use in filenames."""
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def detect_platform() -> str:
    """
    Detect the host operating system.

    Returns:
        One of "linux", "windows", "darwin" (macOS), or "unknown".
    """
    system = platform.system().lower()
    if "linux" in system:
        return "linux"
    if "windows" in system:
        return "windows"
    if "darwin" in system:
        return "darwin"
    return "unknown"
