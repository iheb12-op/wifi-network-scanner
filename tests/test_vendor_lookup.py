"""Unit tests for scanner.vendor_lookup."""

from scanner.vendor_lookup import get_vendor, normalize_mac, UNKNOWN_VENDOR


def test_normalize_mac_with_dashes():
    assert normalize_mac("aa-bb-cc-dd-ee-ff") == "AA:BB:CC:DD:EE:FF"


def test_normalize_mac_no_separators():
    assert normalize_mac("aabbccddeeff") == "AA:BB:CC:DD:EE:FF"


def test_normalize_mac_already_colons():
    assert normalize_mac("aa:bb:cc:dd:ee:ff") == "AA:BB:CC:DD:EE:FF"


def test_get_vendor_known_oui():
    assert get_vendor("B8:27:EB:11:22:33") == "Raspberry Pi Foundation"


def test_get_vendor_unknown_oui():
    assert get_vendor("00:00:00:11:22:33") == UNKNOWN_VENDOR


def test_get_vendor_empty_string():
    assert get_vendor("") == UNKNOWN_VENDOR
