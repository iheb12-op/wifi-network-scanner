"""
statistics.py
-------------
Computes aggregate statistics and summary reports over a list of
scanned AccessPoint objects: counts, signal extremes, channel
distribution, and top networks by signal strength.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from scanner.parser import AccessPoint
from scanner.utils import current_timestamp


@dataclass
class ScanStatistics:
    """Aggregate statistics computed from a single scan's results."""

    total_networks: int
    hidden_networks: int
    open_networks: int
    strongest_signal: int | None
    weakest_signal: int | None
    channel_distribution: dict[int, int] = field(default_factory=dict)
    security_distribution: dict[str, int] = field(default_factory=dict)
    top_networks: list[AccessPoint] = field(default_factory=list)
    timestamp: str = field(default_factory=current_timestamp)

    def to_dict(self) -> dict:
        """Return statistics as a plain dictionary (for export/report)."""
        return {
            "timestamp": self.timestamp,
            "total_networks": self.total_networks,
            "hidden_networks": self.hidden_networks,
            "open_networks": self.open_networks,
            "strongest_signal_dbm": self.strongest_signal,
            "weakest_signal_dbm": self.weakest_signal,
            "channel_distribution": self.channel_distribution,
            "security_distribution": self.security_distribution,
            "top_networks": [ap.to_dict() for ap in self.top_networks],
        }


def compute_statistics(access_points: list[AccessPoint], top_n: int = 10) -> ScanStatistics:
    """
    Compute aggregate statistics for a completed scan.

    Args:
        access_points: List of AccessPoint objects from a scan.
        top_n: Number of strongest networks to include in the top list.

    Returns:
        A populated ScanStatistics object.
    """
    if not access_points:
        return ScanStatistics(
            total_networks=0,
            hidden_networks=0,
            open_networks=0,
            strongest_signal=None,
            weakest_signal=None,
        )

    hidden_count = sum(1 for ap in access_points if ap.hidden)
    open_count = sum(1 for ap in access_points if ap.is_open)
    signals = [ap.signal_dbm for ap in access_points]

    channel_counter = Counter(ap.channel for ap in access_points)
    security_counter = Counter(ap.security for ap in access_points)

    sorted_by_signal = sorted(access_points, key=lambda ap: ap.signal_dbm, reverse=True)

    return ScanStatistics(
        total_networks=len(access_points),
        hidden_networks=hidden_count,
        open_networks=open_count,
        strongest_signal=max(signals),
        weakest_signal=min(signals),
        channel_distribution=dict(sorted(channel_counter.items())),
        security_distribution=dict(security_counter),
        top_networks=sorted_by_signal[:top_n],
    )


def sort_by_signal(access_points: list[AccessPoint], descending: bool = True) -> list[AccessPoint]:
    """Return a new list of access points sorted by signal strength."""
    return sorted(access_points, key=lambda ap: ap.signal_dbm, reverse=descending)


def filter_open_networks(access_points: list[AccessPoint]) -> list[AccessPoint]:
    """Return only the access points that are open (unencrypted)."""
    return [ap for ap in access_points if ap.is_open]


def filter_hidden_networks(access_points: list[AccessPoint]) -> list[AccessPoint]:
    """Return only the access points with hidden (blank) SSIDs."""
    return [ap for ap in access_points if ap.hidden]


def deduplicate(access_points: list[AccessPoint]) -> list[AccessPoint]:
    """
    Remove duplicate access point entries (same BSSID), keeping the
    entry with the strongest signal for each unique BSSID.
    """
    best_by_bssid: dict[str, AccessPoint] = {}
    for ap in access_points:
        existing = best_by_bssid.get(ap.bssid)
        if existing is None or ap.signal_dbm > existing.signal_dbm:
            best_by_bssid[ap.bssid] = ap
    return list(best_by_bssid.values())
