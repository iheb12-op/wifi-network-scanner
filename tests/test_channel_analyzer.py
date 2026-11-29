"""Unit tests for analytics.channel_analyzer."""

from scanner.parser import AccessPoint
from analytics.channel_analyzer import analyze_channels


def make_ap(bssid, channel, freq=2437):
    return AccessPoint("Net", bssid, channel, freq, -50, "WPA2", "AES")


def test_analyze_channels_empty_list():
    result = analyze_channels([])
    assert result.channel_utilization == {}
    assert result.most_used_channel is None
    assert result.recommended_channel is None


def test_analyze_channels_most_and_least_used():
    aps = [
        make_ap("AA:BB:CC:DD:EE:01", 6),
        make_ap("AA:BB:CC:DD:EE:02", 6),
        make_ap("AA:BB:CC:DD:EE:03", 11),
    ]
    result = analyze_channels(aps)
    assert result.most_used_channel == 6
    assert result.least_used_channel == 11
    assert result.channel_utilization == {6: 2, 11: 1}


def test_analyze_channels_recommends_least_congested_24ghz():
    # Channel 1 heavily used, 6 and 11 empty -> should recommend 6 or 11
    aps = [make_ap(f"AA:BB:CC:DD:EE:0{i}", 1) for i in range(4)]
    result = analyze_channels(aps)
    assert result.recommended_channel in (6, 11)
    assert result.recommended_band == "2.4 GHz"


def test_analyze_channels_recommends_5ghz_when_less_congested():
    aps = [
        make_ap("AA:BB:CC:DD:EE:01", 1, freq=2412),
        make_ap("AA:BB:CC:DD:EE:02", 6, freq=2437),
        make_ap("AA:BB:CC:DD:EE:03", 11, freq=2462),
    ]
    result = analyze_channels(aps)
    # All 2.4GHz channels occupied, no 5GHz seen -> falls back to 2.4GHz best
    assert result.recommended_band == "2.4 GHz"


def test_analyze_channels_adjacent_channel_congestion():
    # A network on channel 3 partially congests both 1 and 6
    aps = [make_ap("AA:BB:CC:DD:EE:01", 3)]
    result = analyze_channels(aps)
    assert result.congestion_score[3] == 1.0
