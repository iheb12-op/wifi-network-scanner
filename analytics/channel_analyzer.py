"""
channel_analyzer.py
--------------------
Analyzes channel occupancy across a scan: usage counts, a congestion
score per channel, and an automatic recommendation for the least
congested channel to use.

Congestion modeling is simplified but realistic: on the 2.4 GHz band,
only channels 1, 6, and 11 are non-overlapping in most regions, so
APs on adjacent channels (e.g. 3, 4) partially congest 1 and 6 too.
On 5 GHz, channels are treated as independent (20 MHz spacing is
typically non-overlapping for the common channel set).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scanner.parser import AccessPoint

# 2.4 GHz non-overlapping reference channels
NON_OVERLAPPING_24GHZ = (1, 6, 11)


@dataclass
class ChannelAnalysis:
    """Result of a channel occupancy analysis."""

    channel_utilization: dict[int, int] = field(default_factory=dict)
    congestion_score: dict[int, float] = field(default_factory=dict)
    most_used_channel: int | None = None
    least_used_channel: int | None = None
    recommended_channel: int | None = None
    recommended_band: str = ""

    def to_dict(self) -> dict:
        return {
            "channel_utilization": self.channel_utilization,
            "congestion_score": self.congestion_score,
            "most_used_channel": self.most_used_channel,
            "least_used_channel": self.least_used_channel,
            "recommended_channel": self.recommended_channel,
            "recommended_band": self.recommended_band,
        }


def _is_24ghz(channel: int) -> bool:
    return 1 <= channel <= 14


def _adjacent_overlap_weight(target: int, source: int) -> float:
    """
    Return how much congestion a network on `source` channel contributes
    to `target` channel on the 2.4 GHz band, based on channel distance.
    Directly on-channel = full weight (1.0), decreasing with distance,
    zero beyond 4 channels away (~20 MHz spacing).
    """
    distance = abs(target - source)
    if distance == 0:
        return 1.0
    if distance >= 5:
        return 0.0
    return max(0.0, 1.0 - (distance / 5))


def analyze_channels(access_points: list[AccessPoint]) -> ChannelAnalysis:
    """
    Compute channel occupancy, congestion scores, and a recommendation.

    Args:
        access_points: List of AccessPoint objects from a scan.

    Returns:
        A populated ChannelAnalysis.
    """
    if not access_points:
        return ChannelAnalysis()

    utilization: dict[int, int] = {}
    for ap in access_points:
        utilization[ap.channel] = utilization.get(ap.channel, 0) + 1

    most_used = max(utilization, key=utilization.get)
    least_used = min(utilization, key=utilization.get)

    channels_24ghz = [ch for ch in utilization if _is_24ghz(ch)]
    congestion: dict[int, float] = {}

    for ch in utilization:
        if _is_24ghz(ch):
            score = sum(
                _adjacent_overlap_weight(ch, other_ch) * count
                for other_ch, count in utilization.items()
                if _is_24ghz(other_ch)
            )
        else:
            # 5 GHz: treat as independent, congestion == direct AP count
            score = float(utilization[ch])
        congestion[ch] = round(score, 2)

    # Recommend the least congested channel among the standard
    # non-overlapping 2.4 GHz set, falling back to any unused 5 GHz
    # channel already seen, or channel 1 / 36 as sane defaults.
    candidates_24 = {
        ch: sum(
            _adjacent_overlap_weight(ch, other_ch) * count
            for other_ch, count in utilization.items()
            if _is_24ghz(other_ch)
        )
        for ch in NON_OVERLAPPING_24GHZ
    }
    best_24 = min(candidates_24, key=candidates_24.get)

    candidates_5 = {ch: utilization.get(ch, 0) for ch in utilization if not _is_24ghz(ch)}
    if candidates_5:
        best_5 = min(candidates_5, key=candidates_5.get)
        # Prefer 5 GHz if it's meaningfully less congested (more headroom, less interference)
        if candidates_5[best_5] < candidates_24[best_24]:
            recommended_channel, recommended_band = best_5, "5 GHz"
        else:
            recommended_channel, recommended_band = best_24, "2.4 GHz"
    else:
        recommended_channel, recommended_band = best_24, "2.4 GHz"

    return ChannelAnalysis(
        channel_utilization=dict(sorted(utilization.items())),
        congestion_score=dict(sorted(congestion.items())),
        most_used_channel=most_used,
        least_used_channel=least_used,
        recommended_channel=recommended_channel,
        recommended_band=recommended_band,
    )
