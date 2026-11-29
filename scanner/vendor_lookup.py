"""
vendor_lookup.py
-----------------
Resolves the hardware vendor of a network device from its BSSID
(MAC address) using the OUI (Organizationally Unique Identifier),
i.e. the first three octets of the MAC address.

This uses a small embedded offline OUI table covering common Wi-Fi
chipset and router vendors, so the tool works without any network
or third-party API call (fully offline and privacy-respecting).

For a production system, this table could be extended by loading
the full IEEE OUI database (https://standards-oui.ieee.org/).
"""

from __future__ import annotations

# A compact, illustrative OUI -> Vendor mapping.
# Format: first 3 octets of the MAC (uppercase, colon-separated) -> vendor name
OUI_TABLE: dict[str, str] = {
    "00:1A:11": "Google",
    "3C:5A:B4": "Google",
    "F4:F5:D8": "Google",
    "00:17:88": "Philips",
    "B8:27:EB": "Raspberry Pi Foundation",
    "DC:A6:32": "Raspberry Pi Foundation",
    "E4:5F:01": "Raspberry Pi Foundation",
    "00:0C:29": "VMware",
    "00:50:56": "VMware",
    "00:1B:63": "Apple",
    "3C:15:C2": "Apple",
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "00:23:69": "Cisco",
    "00:1E:F7": "Cisco-Linksys",
    "58:6D:8F": "TP-Link",
    "A0:F3:C1": "TP-Link",
    "EC:08:6B": "TP-Link",
    "00:14:6C": "Netgear",
    "20:E5:2A": "Netgear",
    "9C:D3:6D": "Netgear",
    "00:24:A5": "Belkin",
    "94:10:3E": "Belkin",
    "00:1D:0F": "D-Link",
    "1C:BD:B9": "D-Link",
    "00:26:F2": "Huawei",
    "F4:9F:F3": "Huawei",
    "48:5D:60": "Xiaomi",
    "78:11:DC": "Xiaomi",
    "00:1F:3B": "Intel",
    "3C:A9:F4": "Intel",
    "AC:7B:A1": "Intel",
    "00:16:6F": "Samsung",
    "5C:0A:5B": "Samsung",
    "F8:04:2E": "Samsung",
    "00:1C:BF": "ASUS",
    "1C:87:2C": "ASUS",
    "38:D5:47": "ASUS",
    "00:0F:66": "Ubiquiti",
    "24:A4:3C": "Ubiquiti Networks",
    "FC:EC:DA": "Ubiquiti Networks",
    "00:25:9C": "Actiontec",
    "00:1A:70": "Cisco",
}

UNKNOWN_VENDOR = "Unknown Vendor"


def normalize_mac(bssid: str) -> str:
    """
    Normalize a BSSID/MAC address string to uppercase colon-separated form.

    Accepts input with '-' or ':' separators, or no separators at all.

    Args:
        bssid: The raw MAC address string.

    Returns:
        A normalized MAC string, e.g. "AA:BB:CC:DD:EE:FF".
    """
    cleaned = bssid.strip().upper().replace("-", ":").replace(".", "")
    if ":" not in cleaned and len(cleaned) == 12:
        cleaned = ":".join(cleaned[i : i + 2] for i in range(0, 12, 2))
    return cleaned


def get_vendor(bssid: str) -> str:
    """
    Look up the hardware vendor for a given BSSID using its OUI prefix.

    Args:
        bssid: The device's MAC address (BSSID).

    Returns:
        The vendor name if found, otherwise "Unknown Vendor".
    """
    if not bssid:
        return UNKNOWN_VENDOR

    normalized = normalize_mac(bssid)
    parts = normalized.split(":")
    if len(parts) < 3:
        return UNKNOWN_VENDOR

    oui = ":".join(parts[:3])
    return OUI_TABLE.get(oui, UNKNOWN_VENDOR)
