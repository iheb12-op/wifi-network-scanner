"""
analysis_bundle.py
--------------------
Convenience helper that runs every analytics module against a single
scan's access points and returns everything bundled together. Used by
both the dashboard views and the REST API to avoid duplicating the
"run all analyses" logic.
"""

from __future__ import annotations

from dataclasses import dataclass

from analytics.channel_analyzer import ChannelAnalysis, analyze_channels
from analytics.duplicate_detector import DuplicateGroup, detect_duplicate_ssids
from analytics.health_score import HealthScore, compute_health_score
from analytics.rogue_ap_detector import RogueWarning, detect_rogue_aps
from analytics.security_analytics import SecurityAnalysis, analyze_security
from analytics.vendor_analytics import VendorAnalysis, analyze_vendors
from scanner.parser import AccessPoint
from scanner.statistics import ScanStatistics, compute_statistics


@dataclass
class AnalysisBundle:
    """Every analysis result computed for a single scan."""

    access_points: list[AccessPoint]
    stats: ScanStatistics
    security: SecurityAnalysis
    vendors: VendorAnalysis
    channels: ChannelAnalysis
    health: HealthScore
    duplicates: list[DuplicateGroup]
    rogue_warnings: list[RogueWarning]

    def to_dict(self) -> dict:
        return {
            "access_points": [ap.to_dict() for ap in self.access_points],
            "stats": self.stats.to_dict(),
            "security": self.security.to_dict(),
            "vendors": self.vendors.to_dict(),
            "channels": self.channels.to_dict(),
            "health": self.health.to_dict(),
            "duplicates": [d.to_dict() for d in self.duplicates],
            "rogue_warnings": [w.to_dict() for w in self.rogue_warnings],
        }


def build_analysis_bundle(
    access_points: list[AccessPoint],
    previous_access_points: list[AccessPoint] | None = None,
) -> AnalysisBundle:
    """
    Run every analytics module against a scan's access points.

    Args:
        access_points: The scan to analyze.
        previous_access_points: Optional previous scan, used to improve
            rogue AP detection (unexpected BSSID changes).

    Returns:
        A populated AnalysisBundle.
    """
    return AnalysisBundle(
        access_points=access_points,
        stats=compute_statistics(access_points),
        security=analyze_security(access_points),
        vendors=analyze_vendors(access_points),
        channels=analyze_channels(access_points),
        health=compute_health_score(access_points),
        duplicates=detect_duplicate_ssids(access_points),
        rogue_warnings=detect_rogue_aps(access_points, previous_access_points),
    )
