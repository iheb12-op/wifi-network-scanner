"""Unit tests for analytics.duplicate_detector."""

from scanner.parser import AccessPoint
from analytics.duplicate_detector import detect_duplicate_ssids


def make_ap(ssid, bssid, vendor="Vendor", security="WPA2"):
    return AccessPoint(ssid, bssid, 6, 2437, -50, security, "AES", vendor=vendor)


def test_no_duplicates():
    aps = [make_ap("A", "AA:BB:CC:DD:EE:01"), make_ap("B", "AA:BB:CC:DD:EE:02")]
    assert detect_duplicate_ssids(aps) == []


def test_detects_duplicate_group():
    aps = [
        make_ap("Home", "AA:BB:CC:DD:EE:01"),
        make_ap("Home", "AA:BB:CC:DD:EE:02"),
    ]
    result = detect_duplicate_ssids(aps)
    assert len(result) == 1
    assert result[0].ssid == "Home"
    assert result[0].count == 2


def test_vendor_mismatch_flagged():
    aps = [
        make_ap("Home", "AA:BB:CC:DD:EE:01", vendor="TP-Link"),
        make_ap("Home", "AA:BB:CC:DD:EE:02", vendor="Netgear"),
    ]
    result = detect_duplicate_ssids(aps)
    assert result[0].vendor_mismatch is True


def test_security_mismatch_flagged():
    aps = [
        make_ap("Home", "AA:BB:CC:DD:EE:01", security="WPA2"),
        make_ap("Home", "AA:BB:CC:DD:EE:02", security="Open"),
    ]
    result = detect_duplicate_ssids(aps)
    assert result[0].security_mismatch is True


def test_hidden_ssids_excluded_from_grouping():
    aps = [make_ap("", "AA:BB:CC:DD:EE:01"), make_ap("", "AA:BB:CC:DD:EE:02")]
    assert detect_duplicate_ssids(aps) == []
