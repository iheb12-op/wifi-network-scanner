"""
vendor_analytics.py
--------------------
Aggregates access points by hardware vendor (resolved via OUI lookup)
and computes distribution percentages for dashboards and reports.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from scanner.parser import AccessPoint


@dataclass
class VendorAnalysis:
    """Result of a vendor distribution analysis."""

    vendor_counts: dict[str, int] = field(default_factory=dict)
    vendor_percentages: dict[str, float] = field(default_factory=dict)
    total_vendors: int = 0
    top_vendor: str | None = None

    def to_dict(self) -> dict:
        return {
            "vendor_counts": self.vendor_counts,
            "vendor_percentages": self.vendor_percentages,
            "total_vendors": self.total_vendors,
            "top_vendor": self.top_vendor,
        }


def analyze_vendors(access_points: list[AccessPoint]) -> VendorAnalysis:
    """
    Compute vendor distribution statistics for a scan.

    Args:
        access_points: List of AccessPoint objects from a scan.

    Returns:
        A populated VendorAnalysis.
    """
    if not access_points:
        return VendorAnalysis()

    counts = Counter(ap.vendor or "Unknown Vendor" for ap in access_points)
    total = len(access_points)
    percentages = {
        vendor: round((count / total) * 100, 1) for vendor, count in counts.items()
    }
    top_vendor = counts.most_common(1)[0][0]

    return VendorAnalysis(
        vendor_counts=dict(counts.most_common()),
        vendor_percentages=percentages,
        total_vendors=len(counts),
        top_vendor=top_vendor,
    )
