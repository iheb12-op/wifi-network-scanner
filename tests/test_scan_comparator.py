"""Unit tests for analytics.scan_comparator."""

from scanner.parser import AccessPoint
from analytics.scan_comparator import compare_scans


def make_ap(ssid, bssid, channel=6, signal=-50, security="WPA2"):
    return AccessPoint(ssid, bssid, channel, 2437, signal, security, "AES")


def test_detects_new_networks():
    old = [make_ap("A", "AA:BB:CC:DD:EE:01")]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01"), make_ap("B", "AA:BB:CC:DD:EE:02")]
    result = compare_scans(old, new)
    assert len(result.new_networks) == 1
    assert result.new_networks[0].ssid == "B"


def test_detects_missing_networks():
    old = [make_ap("A", "AA:BB:CC:DD:EE:01"), make_ap("B", "AA:BB:CC:DD:EE:02")]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01")]
    result = compare_scans(old, new)
    assert len(result.missing_networks) == 1
    assert result.missing_networks[0].ssid == "B"


def test_detects_significant_signal_change():
    old = [make_ap("A", "AA:BB:CC:DD:EE:01", signal=-40)]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01", signal=-70)]
    result = compare_scans(old, new, signal_change_threshold_dbm=10)
    assert len(result.signal_changes) == 1
    assert result.signal_changes[0].delta_dbm == -30


def test_ignores_small_signal_change():
    old = [make_ap("A", "AA:BB:CC:DD:EE:01", signal=-40)]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01", signal=-43)]
    result = compare_scans(old, new, signal_change_threshold_dbm=10)
    assert result.signal_changes == []


def test_detects_channel_change():
    old = [make_ap("A", "AA:BB:CC:DD:EE:01", channel=1)]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01", channel=6)]
    result = compare_scans(old, new)
    assert len(result.channel_changes) == 1
    assert result.channel_changes[0].old_value == "1"
    assert result.channel_changes[0].new_value == "6"


def test_detects_security_change():
    old = [make_ap("A", "AA:BB:CC:DD:EE:01", security="WPA2")]
    new = [make_ap("A", "AA:BB:CC:DD:EE:01", security="Open")]
    result = compare_scans(old, new)
    assert len(result.security_changes) == 1
    assert result.security_changes[0].new_value == "Open"


def test_no_changes_for_identical_scans():
    aps = [make_ap("A", "AA:BB:CC:DD:EE:01")]
    result = compare_scans(aps, aps)
    assert result.new_networks == []
    assert result.missing_networks == []
    assert result.signal_changes == []
