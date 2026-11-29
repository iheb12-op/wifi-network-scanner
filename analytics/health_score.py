"""
health_score.py
-----------------
Computes a single 0-100 "Wi-Fi Health Score" summarizing the overall
quality of the wireless environment detected in a scan, combining:

  - Channel congestion (from channel_analyzer)
  - Average signal quality
  - Overall security level
  - Number of overlapping/duplicate networks

Each sub-score is 0-100; the final score is a weighted average.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from analytics.channel_analyzer import analyze_channels
from analytics.duplicate_detector import detect_duplicate_ssids
from analytics.security_analytics import SECURITY_RANK
from scanner.parser import AccessPoint

WEIGHTS = {
    "channel": 0.25,
    "signal": 0.25,
    "security": 0.35,
    "overlap": 0.15,
}


@dataclass
class HealthScore:
    """Result of a Wi-Fi Health Score computation."""

    overall_score: int = 0
    channel_score: int = 0
    signal_score: int = 0
    security_score: int = 0
    overlap_score: int = 0
    recommendations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "overall_score": self.overall_score,
            "channel_score": self.channel_score,
            "signal_score": self.signal_score,
            "security_score": self.security_score,
            "overlap_score": self.overlap_score,
            "recommendations": self.recommendations,
        }


def _channel_sub_score(access_points: list[AccessPoint]) -> int:
    analysis = analyze_channels(access_points)
    if not analysis.congestion_score:
        return 100
    max_congestion = max(analysis.congestion_score.values())
    # Normalize: congestion of 0 -> 100, congestion of 6+ APs stacked -> 0
    score = max(0, 100 - (max_congestion / 6) * 100)
    return round(score)


def _signal_sub_score(access_points: list[AccessPoint]) -> int:
    if not access_points:
        return 100
    avg_quality = sum(ap.signal_quality_percent for ap in access_points) / len(access_points)
    return round(avg_quality)


def _security_sub_score(access_points: list[AccessPoint]) -> int:
    if not access_points:
        return 100
    max_rank = max(SECURITY_RANK.values())
    avg_rank = sum(SECURITY_RANK.get(ap.security, 0) for ap in access_points) / len(access_points)
    return round((avg_rank / max_rank) * 100)


def _overlap_sub_score(access_points: list[AccessPoint]) -> int:
    if not access_points:
        return 100
    duplicates = detect_duplicate_ssids(access_points)
    duplicate_ap_count = sum(group.count for group in duplicates)
    ratio = duplicate_ap_count / len(access_points)
    return round(max(0, 100 - ratio * 100))


def compute_health_score(access_points: list[AccessPoint]) -> HealthScore:
    """
    Compute the overall Wi-Fi Health Score for a scan.

    Args:
        access_points: List of AccessPoint objects from a scan.

    Returns:
        A populated HealthScore with sub-scores and recommendations.
    """
    if not access_points:
        return HealthScore(
            overall_score=100,
            channel_score=100,
            signal_score=100,
            security_score=100,
            overlap_score=100,
            recommendations=["No networks detected to analyze."],
        )

    channel_score = _channel_sub_score(access_points)
    signal_score = _signal_sub_score(access_points)
    security_score = _security_sub_score(access_points)
    overlap_score = _overlap_sub_score(access_points)

    overall = round(
        channel_score * WEIGHTS["channel"]
        + signal_score * WEIGHTS["signal"]
        + security_score * WEIGHTS["security"]
        + overlap_score * WEIGHTS["overlap"]
    )

    recommendations: list[str] = []
    if channel_score < 60:
        recommendations.append(
            "High channel congestion detected. Switch to a less-used "
            "channel (see Channel Analyzer recommendation)."
        )
    if signal_score < 50:
        recommendations.append(
            "Average signal quality is low. Consider relocating the "
            "access point or adding a repeater/mesh node."
        )
    if security_score < 60:
        recommendations.append(
            "Overall security level is weak. Upgrade open/WEP/WPA "
            "networks to WPA2 or WPA3."
        )
    if overlap_score < 70:
        recommendations.append(
            "Multiple overlapping networks with the same SSID detected. "
            "Review the Duplicate SSID report for possible rogue APs."
        )
    if not recommendations:
        recommendations.append("Wi-Fi environment looks healthy. No immediate action needed.")

    return HealthScore(
        overall_score=overall,
        channel_score=channel_score,
        signal_score=signal_score,
        security_score=security_score,
        overlap_score=overlap_score,
        recommendations=recommendations,
    )
