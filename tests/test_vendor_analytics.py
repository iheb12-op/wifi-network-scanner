"""Unit tests for analytics.vendor_analytics."""

from scanner.parser import AccessPoint
from analytics.vendor_analytics import analyze_vendors


def make_ap(bssid, vendor):
    return AccessPoint("Net", bssid, 6, 2437, -50, "WPA2", "AES", vendor=vendor)


def test_analyze_vendors_empty_list():
    result = analyze_vendors([])
    assert result.vendor_counts == {}
    assert result.top_vendor is None


def test_analyze_vendors_counts_and_percentages():
    aps = [
        make_ap("AA:BB:CC:DD:EE:01", "TP-Link"),
        make_ap("AA:BB:CC:DD:EE:02", "TP-Link"),
        make_ap("AA:BB:CC:DD:EE:03", "Apple"),
    ]
    result = analyze_vendors(aps)
    assert result.vendor_counts == {"TP-Link": 2, "Apple": 1}
    assert result.vendor_percentages["TP-Link"] == 66.7
    assert result.top_vendor == "TP-Link"
    assert result.total_vendors == 2


def test_analyze_vendors_unknown_defaults():
    aps = [make_ap("AA:BB:CC:DD:EE:01", "")]
    result = analyze_vendors(aps)
    assert "Unknown Vendor" in result.vendor_counts
