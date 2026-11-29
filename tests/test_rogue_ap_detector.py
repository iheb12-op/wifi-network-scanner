"""Unit tests for analytics.rogue_ap_detector."""

from scanner.parser import AccessPoint
from analytics.rogue_ap_detector import detect_rogue_aps


def make_ap(ssid, bssid, vendor="Vendor", security="WPA2"):
    return AccessPoint(ssid, bssid, 6, 2437, -50, security, "AES", vendor=vendor)


def test_no_warnings_for_clean_scan():
    aps = [make_ap("A", "AA:BB:CC:DD:EE:01"), make_ap("B", "AA:BB:CC:DD:EE:02")]
    assert detect_rogue_aps(aps) == []


def test_warns_on_vendor_mismatch_duplicate_ssid():
    aps = [
        make_ap("Home", "AA:BB:CC:DD:EE:01", vendor="TP-Link"),
        make_ap("Home", "AA:BB:CC:DD:EE:02", vendor="Netgear"),
    ]
    warnings = detect_rogue_aps(aps)
    assert any(w.reason == "Same SSID, different vendors" for w in warnings)


def test_warns_on_security_mismatch_duplicate_ssid():
    aps = [
        make_ap("Home", "AA:BB:CC:DD:EE:01", security="WPA2"),
        make_ap("Home", "AA:BB:CC:DD:EE:02", security="Open"),
    ]
    warnings = detect_rogue_aps(aps)
    assert any(w.reason == "Same SSID, different security types" and w.severity == "high" for w in warnings)


def test_warns_on_unexpected_new_bssid():
    previous = [make_ap("Home", "AA:BB:CC:DD:EE:01")]
    current = [make_ap("Home", "AA:BB:CC:DD:EE:99")]
    warnings = detect_rogue_aps(current, previous)
    assert any(w.reason == "Unexpected new BSSID for known SSID" for w in warnings)


def test_no_warning_when_bssid_unchanged():
    previous = [make_ap("Home", "AA:BB:CC:DD:EE:01")]
    current = [make_ap("Home", "AA:BB:CC:DD:EE:01")]
    warnings = detect_rogue_aps(current, previous)
    assert warnings == []
