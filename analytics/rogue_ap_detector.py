"""
rogue_ap_detector.py
----------------------
Passive, heuristic-only detection of suspicious access point
situations that MAY indicate a rogue/evil-twin AP or a misconfigured
network. This module never performs any active or offensive action —
it only reasons over information already collected during normal
passive scans (current scan + optionally the previous scan).

Detected patterns are heuristics, not proof: legitimate reasons exist
for most of them (e.g. an ISP replacing a router changes its BSSID).
Always investigate manually before taking action.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from analytics.duplicate_detector import detect_duplicate_ssids
from scanner.parser import AccessPoint


@dataclass
class RogueWarning:
    """A single heuristic warning about a potentially suspicious AP situation."""

    ssid: str
    reason: str
    severity: str  # "low", "medium", "high"
    details: str

    def to_dict(self) -> dict:
        return {
            "ssid": self.ssid,
            "reason": self.reason,
            "severity": self.severity,
            "details": self.details,
        }


def detect_rogue_aps(
    access_points: list[AccessPoint],
    previous_access_points: list[AccessPoint] | None = None,
) -> list[RogueWarning]:
    """
    Run passive heuristics to flag potentially suspicious AP situations.

    Heuristics implemented:
      1. Same SSID broadcast with different vendors (possible evil twin).
      2. Same SSID broadcast with different security/encryption types.
      3. A previously-seen SSID now appears on an unexpected new BSSID
         (possible impersonation), when a previous scan is provided.

    Args:
        access_points: The current scan's access points.
        previous_access_points: Optional previous scan, for BSSID-change
            detection.

    Returns:
        A list of RogueWarning objects. Empty if nothing suspicious found.
    """
    warnings: list[RogueWarning] = []

    for group in detect_duplicate_ssids(access_points):
        if group.vendor_mismatch:
            warnings.append(
                RogueWarning(
                    ssid=group.ssid,
                    reason="Same SSID, different vendors",
                    severity="medium",
                    details=(
                        f"SSID '{group.ssid}' is broadcast by {group.count} "
                        f"access points from different vendors: "
                        f"{', '.join(sorted(set(group.vendors)))}. This can be "
                        "legitimate (mesh systems) but also matches an "
                        "evil-twin pattern — verify manually."
                    ),
                )
            )
        if group.security_mismatch:
            warnings.append(
                RogueWarning(
                    ssid=group.ssid,
                    reason="Same SSID, different security types",
                    severity="high",
                    details=(
                        f"SSID '{group.ssid}' is broadcast with inconsistent "
                        f"security types: {', '.join(sorted(set(group.security_types)))}. "
                        "An attacker may be broadcasting a weaker-security "
                        "clone of a legitimate network to capture credentials."
                    ),
                )
            )

    if previous_access_points:
        previous_by_ssid: dict[str, set[str]] = {}
        for ap in previous_access_points:
            if ap.ssid:
                previous_by_ssid.setdefault(ap.ssid, set()).add(ap.bssid)

        for ap in access_points:
            if not ap.ssid:
                continue
            known_bssids = previous_by_ssid.get(ap.ssid)
            if known_bssids and ap.bssid not in known_bssids:
                warnings.append(
                    RogueWarning(
                        ssid=ap.ssid,
                        reason="Unexpected new BSSID for known SSID",
                        severity="medium",
                        details=(
                            f"SSID '{ap.ssid}' was previously seen on "
                            f"{', '.join(sorted(known_bssids))} but now also "
                            f"appears on {ap.bssid}. This can happen after a "
                            "router replacement or firmware update, but may "
                            "also indicate impersonation — verify manually."
                        ),
                    )
                )

    return warnings
