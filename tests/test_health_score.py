"""Unit tests for analytics.health_score."""

from scanner.parser import AccessPoint
from analytics.health_score import compute_health_score


def make_ap(ssid, bssid, channel=6, signal=-50, security="WPA2"):
    return AccessPoint(ssid, bssid, channel, 2437, signal, security, "AES")


def test_empty_scan_returns_perfect_score():
    result = compute_health_score([])
    assert result.overall_score == 100


def test_strong_healthy_scan_scores_high():
    aps = [make_ap("A", "AA:BB:CC:DD:EE:01", channel=6, signal=-35, security="WPA3")]
    result = compute_health_score(aps)
    assert result.overall_score >= 80


def test_weak_open_scan_scores_low():
    aps = [
        make_ap("A", "AA:BB:CC:DD:EE:01", signal=-90, security="Open"),
        make_ap("A", "AA:BB:CC:DD:EE:02", signal=-90, security="Open"),
    ]
    result = compute_health_score(aps)
    assert result.overall_score < 50


def test_recommendations_present_for_weak_scan():
    aps = [make_ap("A", "AA:BB:CC:DD:EE:01", security="Open", signal=-95)]
    result = compute_health_score(aps)
    assert len(result.recommendations) > 0


def test_all_sub_scores_bounded_0_100():
    aps = [make_ap(f"Net{i}", f"AA:BB:CC:DD:EE:{i:02d}", channel=6, signal=-50, security="WPA2") for i in range(8)]
    result = compute_health_score(aps)
    for score in [result.overall_score, result.channel_score, result.signal_score,
                  result.security_score, result.overlap_score]:
        assert 0 <= score <= 100
