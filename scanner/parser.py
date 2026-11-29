"""
parser.py
---------
Defines the AccessPoint data model and parsers that convert raw output
from OS-level Wi-Fi tools (nmcli, netsh, iwlist) into structured
AccessPoint objects.

Only publicly broadcast information is parsed: SSID, BSSID, channel,
frequency, signal strength, and security/encryption type. No packet
capture, injection, or credential-related data is ever processed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from scanner.vendor_lookup import get_vendor
from scanner.utils import rssi_to_quality


@dataclass
class AccessPoint:
    """Represents a single Wi-Fi access point discovered during a scan."""

    ssid: str
    bssid: str
    channel: int
    frequency_mhz: int
    signal_dbm: int
    security: str
    encryption: str
    hidden: bool = False
    vendor: str = field(default="")
    latitude: float | None = None
    longitude: float | None = None

    def __post_init__(self) -> None:
        if not self.vendor:
            self.vendor = get_vendor(self.bssid)

    @property
    def signal_quality_percent(self) -> int:
        """Signal quality as a 0-100 percentage derived from RSSI."""
        return rssi_to_quality(self.signal_dbm)

    @property
    def is_open(self) -> bool:
        """True if the network has no encryption (open network)."""
        return self.security.strip().upper() in ("", "OPEN", "NONE")

    def to_dict(self) -> dict:
        """Return this access point as a plain dictionary (for export)."""
        return {
            "ssid": self.ssid if self.ssid else "<Hidden Network>",
            "bssid": self.bssid,
            "channel": self.channel,
            "frequency_mhz": self.frequency_mhz,
            "signal_dbm": self.signal_dbm,
            "signal_quality_percent": self.signal_quality_percent,
            "security": self.security,
            "encryption": self.encryption,
            "hidden": self.hidden,
            "vendor": self.vendor,
            "latitude": self.latitude,
            "longitude": self.longitude,
        }


def _channel_from_frequency(freq_mhz: int) -> int:
    """
    Derive the Wi-Fi channel number from a frequency in MHz.

    Supports 2.4 GHz and 5 GHz bands using standard channel spacing.
    """
    if freq_mhz == 2484:
        return 14
    if 2412 <= freq_mhz <= 2472:
        return (freq_mhz - 2407) // 5
    if 5000 <= freq_mhz <= 5900:
        return (freq_mhz - 5000) // 5
    return 0


def parse_nmcli_output(raw_output: str) -> list[AccessPoint]:
    """
    Parse the output of:
        nmcli -t -f SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY dev wifi list

    The `-t` (terse) flag produces colon-separated fields, one AP per line.

    Args:
        raw_output: Raw stdout text from the nmcli command.

    Returns:
        A list of parsed AccessPoint objects.
    """
    access_points: list[AccessPoint] = []

    for line in raw_output.strip().splitlines():
        if not line:
            continue

        # nmcli escapes ':' inside the BSSID field as '\:', so BSSID
        # fields contain 5 escaped colons. We temporarily protect them.
        protected = line.replace("\\:", "\x00")
        fields = protected.split(":")
        if len(fields) < 6:
            continue

        ssid = fields[0].replace("\x00", ":")
        bssid = fields[1].replace("\x00", ":")
        try:
            channel = int(fields[2]) if fields[2] else 0
        except ValueError:
            channel = 0
        try:
            freq_mhz = int(re.sub(r"[^\d]", "", fields[3])) if fields[3] else 0
        except ValueError:
            freq_mhz = 0
        try:
            signal_percent = int(fields[4]) if fields[4] else 0
        except ValueError:
            signal_percent = 0
        # Convert nmcli's 0-100 signal percent to an approximate dBm value
        signal_dbm = -100 + int(signal_percent / 2)

        security_raw = ":".join(fields[5:]).replace("\x00", ":").strip()
        security, encryption = _classify_security(security_raw)
        hidden = not ssid

        access_points.append(
            AccessPoint(
                ssid=ssid,
                bssid=bssid,
                channel=channel,
                frequency_mhz=freq_mhz,
                signal_dbm=signal_dbm,
                security=security,
                encryption=encryption,
                hidden=hidden,
            )
        )

    return access_points


def _classify_security(raw: str) -> tuple[str, str]:
    """
    Classify a raw security string (as reported by nmcli/iwlist) into a
    normalized (security_type, encryption) pair.

    Args:
        raw: The raw security string, e.g. "WPA2 WPA3", "WEP", "" (open).

    Returns:
        A tuple of (security_type, encryption_description).
    """
    raw_upper = raw.upper()

    if not raw_upper or raw_upper in ("NONE", "--", "OUVERT", "AUCUNE"):
        return "Open", "None"
    if "WPA3" in raw_upper:
        return "WPA3", "SAE" if "SAE" in raw_upper else "AES/CCMP"
    if "WPA2" in raw_upper:
        return "WPA2", "AES/CCMP" if "CCMP" in raw_upper or True else "TKIP"
    if "WPA" in raw_upper:
        return "WPA", "TKIP"
    if "WEP" in raw_upper:
        return "WEP", "WEP"

    return "Unknown", raw or "Unknown"


def parse_iwlist_output(raw_output: str) -> list[AccessPoint]:
    """
    Parse the output of `iwlist <interface> scan` (older Linux tool,
    used as a fallback when nmcli is unavailable).

    Args:
        raw_output: Raw stdout text from the iwlist command.

    Returns:
        A list of parsed AccessPoint objects.
    """
    access_points: list[AccessPoint] = []
    cells = re.split(r"Cell \d+ - ", raw_output)[1:]  # skip preamble

    for cell in cells:
        bssid_match = re.search(r"Address:\s*([0-9A-Fa-f:]{17})", cell)
        ssid_match = re.search(r'ESSID:"([^"]*)"', cell)
        freq_match = re.search(r"Frequency:([\d.]+)\s*GHz", cell)
        channel_match = re.search(r"Channel[:=](\d+)", cell)
        signal_match = re.search(r"Signal level=(-?\d+)\s*dBm", cell)
        enc_match = re.search(r"Encryption key:(on|off)", cell)

        bssid = bssid_match.group(1) if bssid_match else "00:00:00:00:00:00"
        ssid = ssid_match.group(1) if ssid_match else ""
        freq_mhz = int(float(freq_match.group(1)) * 1000) if freq_match else 0
        channel = (
            int(channel_match.group(1))
            if channel_match
            else _channel_from_frequency(freq_mhz)
        )
        signal_dbm = int(signal_match.group(1)) if signal_match else -100
        encrypted = enc_match.group(1) == "on" if enc_match else False

        if not encrypted:
            security, encryption = "Open", "None"
        elif "WPA3" in cell:
            security, encryption = "WPA3", "SAE"
        elif "WPA2" in cell:
            security, encryption = "WPA2", "AES/CCMP"
        elif "WPA" in cell:
            security, encryption = "WPA", "TKIP"
        else:
            security, encryption = "WEP", "WEP"

        access_points.append(
            AccessPoint(
                ssid=ssid,
                bssid=bssid,
                channel=channel,
                frequency_mhz=freq_mhz,
                signal_dbm=signal_dbm,
                security=security,
                encryption=encryption,
                hidden=not ssid,
            )
        )

    return access_points


def parse_netsh_output(raw_output: str) -> list[AccessPoint]:
    """
    Parse the output of `netsh wlan show networks mode=Bssid` (Windows).

    Handles both English and French Windows locales, since netsh
    localizes field labels (e.g. "Authentication" / "Authentification",
    "Channel" / "Canal") while keeping "SSID", "BSSID", and "Signal"
    identical across locales.

    Args:
        raw_output: Raw stdout text from the netsh command.

    Returns:
        A list of parsed AccessPoint objects.
    """
    access_points: list[AccessPoint] = []
    # Defensive normalization: netsh sometimes uses non-breaking spaces
    # (U+00A0) around ':' in localized labels, which can slip through
    # as mojibake if the output was ever decoded with the wrong
    # encoding upstream. Normalize them to regular spaces.
    raw_output = raw_output.replace("\xa0", " ").replace("\u00c2", "")
    # Negative lookbehind avoids matching the "SSID" inside "BSSID".
    blocks = re.split(r"(?<!B)SSID \d+\s*:\s*", raw_output)[1:]

    for block in blocks:
        lines = block.splitlines()
        ssid = lines[0].strip() if lines else ""
        security_match = re.search(
            r"(?:Authentication|Authentification)\s*:\s*(.+)", block
        )
        encryption_match = re.search(
            r"(?:Encryption|Chiffrement)\s*:\s*(.+)", block
        )
        security_raw = security_match.group(1).strip() if security_match else ""
        encryption = encryption_match.group(1).strip() if encryption_match else "None"
        security, _ = _classify_security(security_raw)

        # netsh lists BSSIDs nested under each SSID block. Split into
        # per-BSSID sub-blocks so Signal/Channel can be found regardless
        # of their order or the locale's field labels.
        bssid_chunks = re.split(r"BSSID \d+\s*:\s*", block)[1:]

        bssid_entries = []
        for chunk in bssid_chunks:
            bssid_match = re.match(r"([0-9A-Fa-f:]{17})", chunk.strip())
            signal_match = re.search(r"Signal\s*:\s*(\d+)\s*%", chunk)
            channel_match = re.search(r"(?:Channel|Canal)\s*:\s*(\d+)", chunk)
            if bssid_match and signal_match and channel_match:
                bssid_entries.append(
                    (bssid_match.group(1), signal_match.group(1), channel_match.group(1))
                )

        if not bssid_entries:
            continue

        for bssid, signal_percent, channel in bssid_entries:
            signal_dbm = -100 + int(int(signal_percent) / 2)
            channel_int = int(channel)
            freq_mhz = 2407 + channel_int * 5 if channel_int <= 14 else 5000 + channel_int * 5
            access_points.append(
                AccessPoint(
                    ssid=ssid,
                    bssid=bssid,
                    channel=channel_int,
                    frequency_mhz=freq_mhz,
                    signal_dbm=signal_dbm,
                    security=security,
                    encryption=encryption,
                    hidden=not ssid,
                )
            )

    return access_points
