"""
duplicate_detector.py
-----------------------
Detects networks broadcasting the same SSID from multiple BSSIDs.
This is common and legitimate for mesh systems and multi-AP setups,
but can also be a signal of a rogue/evil-twin access point, so each
duplicate group is annotated with whether vendors/security match.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scanner.parser import AccessPoint


@dataclass
class DuplicateGroup:
    """A group of access points sharing the same SSID."""

    ssid: str
    count: int
    bssids: list[str]
    vendors: list[str]
    vendor_mismatch: bool
    security_types: list[str]
    security_mismatch: bool

    def to_dict(self) -> dict:
        return {
            "ssid": self.ssid,
            "count": self.count,
            "bssids": self.bssids,
            "vendors": self.vendors,
            "vendor_mismatch": self.vendor_mismatch,
            "security_types": self.security_types,
            "security_mismatch": self.security_mismatch,
        }


def detect_duplicate_ssids(access_points: list[AccessPoint]) -> list[DuplicateGroup]:
    """
    Group access points by SSID and return only groups with 2+ members.

    Args:
        access_points: List of AccessPoint objects from a scan.

    Returns:
        A list of DuplicateGroup objects, one per duplicated SSID
        (hidden/blank SSIDs are excluded since they can't be meaningfully
        grouped).
    """
    groups: dict[str, list[AccessPoint]] = {}
    for ap in access_points:
        if not ap.ssid:
            continue
        groups.setdefault(ap.ssid, []).append(ap)

    duplicates: list[DuplicateGroup] = []
    for ssid, members in groups.items():
        if len(members) < 2:
            continue

        vendors = [m.vendor for m in members]
        security_types = [m.security for m in members]

        duplicates.append(
            DuplicateGroup(
                ssid=ssid,
                count=len(members),
                bssids=[m.bssid for m in members],
                vendors=vendors,
                vendor_mismatch=len(set(vendors)) > 1,
                security_types=security_types,
                security_mismatch=len(set(security_types)) > 1,
            )
        )

    return sorted(duplicates, key=lambda g: g.count, reverse=True)
