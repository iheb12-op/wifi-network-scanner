"""Unit tests for analytics.security_analytics."""

from scanner.parser import AccessPoint
from analytics.security_analytics import analyze_security


def make_ap(bssid, security):
    return AccessPoint("Net", bssid, 6, 2437, -50, security, "AES")


def test_analyze_security_empty_list():
    result = analyze_security([])
    assert result.security_counts == {}
    assert result.recommendations == []


def test_analyze_security_counts():
    aps = [
        make_ap("AA:BB:CC:DD:EE:01", "WPA2"),
        make_ap("AA:BB:CC:DD:EE:02", "Open"),
        make_ap("AA:BB:CC:DD:EE:03", "WEP"),
    ]
    result = analyze_security(aps)
    assert result.security_counts == {"WPA2": 1, "Open": 1, "WEP": 1}


def test_analyze_security_recommends_wep_upgrade():
    aps = [make_ap("AA:BB:CC:DD:EE:01", "WEP")]
    result = analyze_security(aps)
    assert any("WEP" in r for r in result.recommendations)


def test_analyze_security_recommends_open_upgrade():
    aps = [make_ap("AA:BB:CC:DD:EE:01", "Open")]
    result = analyze_security(aps)
    assert any("open" in r.lower() for r in result.recommendations)


def test_analyze_security_all_strong_no_warnings():
    aps = [make_ap("AA:BB:CC:DD:EE:01", "WPA3")]
    result = analyze_security(aps)
    assert "No action needed" in result.recommendations[0] or "strong" in result.recommendations[0].lower()


def test_analyze_security_average_score_reflects_mix():
    aps = [make_ap("AA:BB:CC:DD:EE:01", "Open"), make_ap("AA:BB:CC:DD:EE:02", "WPA3")]
    result = analyze_security(aps)
    assert result.average_security_score == 2.0  # (0 + 4) / 2
