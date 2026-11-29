"""Unit tests for scanner.statistics."""

from scanner.parser import AccessPoint
from scanner.statistics import (
    compute_statistics,
    sort_by_signal,
    filter_open_networks,
    filter_hidden_networks,
    deduplicate,
)


def make_ap(ssid="Test", bssid="AA:BB:CC:DD:EE:01", signal=-50,
            security="WPA2", channel=6, hidden=False):
    return AccessPoint(
        ssid=ssid, bssid=bssid, channel=channel, frequency_mhz=2437,
        signal_dbm=signal, security=security, encryption="AES", hidden=hidden,
    )


def test_compute_statistics_empty_list():
    stats = compute_statistics([])
    assert stats.total_networks == 0
    assert stats.strongest_signal is None
    assert stats.weakest_signal is None


def test_compute_statistics_counts():
    aps = [
        make_ap(ssid="A", bssid="AA:BB:CC:DD:EE:01", signal=-40, security="WPA2"),
        make_ap(ssid="", bssid="AA:BB:CC:DD:EE:02", signal=-60, security="Open", hidden=True),
        make_ap(ssid="C", bssid="AA:BB:CC:DD:EE:03", signal=-80, security="Open"),
    ]
    stats = compute_statistics(aps)
    assert stats.total_networks == 3
    assert stats.hidden_networks == 1
    assert stats.open_networks == 2
    assert stats.strongest_signal == -40
    assert stats.weakest_signal == -80


def test_sort_by_signal_descending():
    aps = [make_ap(bssid="AA:BB:CC:DD:EE:01", signal=-80), make_ap(bssid="AA:BB:CC:DD:EE:02", signal=-40)]
    result = sort_by_signal(aps)
    assert result[0].signal_dbm == -40
    assert result[1].signal_dbm == -80


def test_filter_open_networks():
    aps = [
        make_ap(bssid="AA:BB:CC:DD:EE:01", security="Open"),
        make_ap(bssid="AA:BB:CC:DD:EE:02", security="WPA2"),
    ]
    result = filter_open_networks(aps)
    assert len(result) == 1
    assert result[0].security == "Open"


def test_filter_hidden_networks():
    aps = [
        make_ap(bssid="AA:BB:CC:DD:EE:01", hidden=True),
        make_ap(bssid="AA:BB:CC:DD:EE:02", hidden=False),
    ]
    result = filter_hidden_networks(aps)
    assert len(result) == 1
    assert result[0].hidden is True


def test_deduplicate_keeps_strongest_signal():
    aps = [
        make_ap(bssid="AA:BB:CC:DD:EE:01", signal=-80),
        make_ap(bssid="AA:BB:CC:DD:EE:01", signal=-40),  # duplicate BSSID, stronger
    ]
    result = deduplicate(aps)
    assert len(result) == 1
    assert result[0].signal_dbm == -40
