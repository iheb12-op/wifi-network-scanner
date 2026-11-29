"""
security_analytics.py
-----------------------
Aggregates access points by security type (Open, WEP, WPA, WPA2,
WPA3) and generates human-readable security recommendations for
weak or risky configurations found in the scan.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from scanner.parser import AccessPoint

SECURITY_RANK = {"Open": 0, "WEP": 1, "WPA": 2, "WPA2": 3, "WPA3": 4, "Unknown": 0}


@dataclass
class SecurityAnalysis:
    """Result of a security distribution analysis."""

    security_counts: dict[str, int] = field(default_factory=dict)
    security_percentages: dict[str, float] = field(default_factory=dict)
    recommendations: list[str] = field(default_factory=list)
    average_security_score: float = 0.0

    def to_dict(self) -> dict:
        return {
            "security_counts": self.security_counts,
            "security_percentages": self.security_percentages,
            "recommendations": self.recommendations,
            "average_security_score": self.average_security_score,
        }


def analyze_security(access_points: list[AccessPoint]) -> SecurityAnalysis:
    """
    Compute security-type distribution and generate recommendations.

    Args:
        access_points: List of AccessPoint objects from a scan.

    Returns:
        A populated SecurityAnalysis.
    """
    if not access_points:
        return SecurityAnalysis()

    counts = Counter(ap.security for ap in access_points)
    total = len(access_points)
    percentages = {sec: round((count / total) * 100, 1) for sec, count in counts.items()}

    scores = [SECURITY_RANK.get(ap.security, 0) for ap in access_points]
    avg_score = round(sum(scores) / len(scores), 2) if scores else 0.0

    recommendations: list[str] = []
    open_count = counts.get("Open", 0)
    wep_count = counts.get("WEP", 0)
    wpa_count = counts.get("WPA", 0)
    wpa3_count = counts.get("WPA3", 0)

    if wep_count:
        recommendations.append(
            f"{wep_count} network(s) still use WEP, an obsolete and easily "
            "broken protocol. Upgrade to WPA2 or WPA3 immediately."
        )
    if open_count:
        recommendations.append(
            f"{open_count} network(s) are open (unencrypted). Any nearby "
            "device can read traffic on these networks; enable WPA2/WPA3."
        )
    if wpa_count:
        recommendations.append(
            f"{wpa_count} network(s) use legacy WPA (TKIP). Consider "
            "upgrading to WPA2 or WPA3 for stronger encryption."
        )
    if wpa3_count == 0 and total > 0:
        recommendations.append(
            "No WPA3 networks detected. Where hardware supports it, WPA3 "
            "offers the strongest available protection."
        )
    if not recommendations:
        recommendations.append(
            "All detected networks use modern, strong security. No action needed."
        )

    return SecurityAnalysis(
        security_counts=dict(counts),
        security_percentages=percentages,
        recommendations=recommendations,
        average_security_score=avg_score,
    )
