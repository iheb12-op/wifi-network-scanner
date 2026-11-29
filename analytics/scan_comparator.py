"""
scan_comparator.py
--------------------
Compares two scans (e.g. current vs. previous, or any two historical
scans) and reports new networks, missing networks, and per-network
signal/channel/security changes. Powers Scan Comparison, Notifications,
and the Scan History Dashboard's "evolution" views.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from scanner.parser import AccessPoint


@dataclass
class SignalChange:
    bssid: str
    ssid: str
    old_signal_dbm: int
    new_signal_dbm: int
    delta_dbm: int

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "old_signal_dbm": self.old_signal_dbm,
            "new_signal_dbm": self.new_signal_dbm,
            "delta_dbm": self.delta_dbm,
        }


@dataclass
class FieldChange:
    bssid: str
    ssid: str
    old_value: str
    new_value: str

    def to_dict(self) -> dict:
        return {
            "bssid": self.bssid,
            "ssid": self.ssid,
            "old_value": self.old_value,
            "new_value": self.new_value,
        }


@dataclass
class ScanComparison:
    """Result of comparing two scans."""

    new_networks: list[AccessPoint] = field(default_factory=list)
    missing_networks: list[AccessPoint] = field(default_factory=list)
    signal_changes: list[SignalChange] = field(default_factory=list)
    channel_changes: list[FieldChange] = field(default_factory=list)
    security_changes: list[FieldChange] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "new_networks": [ap.to_dict() for ap in self.new_networks],
            "missing_networks": [ap.to_dict() for ap in self.missing_networks],
            "signal_changes": [c.to_dict() for c in self.signal_changes],
            "channel_changes": [c.to_dict() for c in self.channel_changes],
            "security_changes": [c.to_dict() for c in self.security_changes],
        }


def compare_scans(
    old_access_points: list[AccessPoint],
    new_access_points: list[AccessPoint],
    signal_change_threshold_dbm: int = 10,
) -> ScanComparison:
    """
    Compare two scans, keyed by BSSID.

    Args:
        old_access_points: The earlier scan's access points.
        new_access_points: The later scan's access points.
        signal_change_threshold_dbm: Minimum |delta| in dBm to report a
            signal change as significant.

    Returns:
        A populated ScanComparison.
    """
    old_by_bssid = {ap.bssid: ap for ap in old_access_points}
    new_by_bssid = {ap.bssid: ap for ap in new_access_points}

    new_networks = [ap for bssid, ap in new_by_bssid.items() if bssid not in old_by_bssid]
    missing_networks = [ap for bssid, ap in old_by_bssid.items() if bssid not in new_by_bssid]

    signal_changes: list[SignalChange] = []
    channel_changes: list[FieldChange] = []
    security_changes: list[FieldChange] = []

    for bssid, new_ap in new_by_bssid.items():
        old_ap = old_by_bssid.get(bssid)
        if old_ap is None:
            continue

        delta = new_ap.signal_dbm - old_ap.signal_dbm
        if abs(delta) >= signal_change_threshold_dbm:
            signal_changes.append(
                SignalChange(
                    bssid=bssid,
                    ssid=new_ap.ssid or "<Hidden Network>",
                    old_signal_dbm=old_ap.signal_dbm,
                    new_signal_dbm=new_ap.signal_dbm,
                    delta_dbm=delta,
                )
            )

        if old_ap.channel != new_ap.channel:
            channel_changes.append(
                FieldChange(
                    bssid=bssid,
                    ssid=new_ap.ssid or "<Hidden Network>",
                    old_value=str(old_ap.channel),
                    new_value=str(new_ap.channel),
                )
            )

        if old_ap.security != new_ap.security:
            security_changes.append(
                FieldChange(
                    bssid=bssid,
                    ssid=new_ap.ssid or "<Hidden Network>",
                    old_value=old_ap.security,
                    new_value=new_ap.security,
                )
            )

    return ScanComparison(
        new_networks=new_networks,
        missing_networks=missing_networks,
        signal_changes=signal_changes,
        channel_changes=channel_changes,
        security_changes=security_changes,
    )
