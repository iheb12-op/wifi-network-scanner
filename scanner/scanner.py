"""
scanner.py
----------
Core scanning engine. Invokes the appropriate OS-native Wi-Fi scanning
utility (nmcli on Linux, netsh on Windows, iwlist as a Linux fallback)
via subprocess, then delegates parsing to parser.py.

IMPORTANT / SECURITY NOTE:
This module only ever invokes read-only, passive scanning commands
that are part of the standard operating system network stack. It does
NOT perform packet injection, deauthentication, monitor-mode capture,
or any offensive action. It reads only what access points already
broadcast publicly (SSID, BSSID, channel, signal, security type).

A --demo mode is included so the CLI and reports can be evaluated on
machines without a Wi-Fi adapter (e.g. CI pipelines, virtual machines).
"""

from __future__ import annotations

import logging
import random
import subprocess
import time

from scanner.parser import AccessPoint, parse_nmcli_output, parse_iwlist_output, parse_netsh_output
from scanner.utils import detect_platform

logger = logging.getLogger("wifi_scanner")


class ScanError(Exception):
    """Raised when a Wi-Fi scan cannot be completed."""


class WifiScanner:
    """Performs passive Wi-Fi scans using native OS tools."""

    def __init__(self, interface: str | None = None, demo: bool = False) -> None:
        """
        Args:
            interface: Wireless interface name (Linux only, e.g. "wlan0").
                       If None, nmcli's default interface is used.
            demo: If True, generate realistic simulated scan results
                  instead of calling OS tools. Useful for machines with
                  no Wi-Fi hardware, or for demos/screenshots.
        """
        self.interface = interface
        self.demo = demo
        self.platform = detect_platform()

    def scan(self) -> list[AccessPoint]:
        """
        Perform a single Wi-Fi scan.

        Returns:
            A list of AccessPoint objects discovered in this scan.

        Raises:
            ScanError: If the scan could not be completed on this system.
        """
        if self.demo:
            logger.info("Running scan in DEMO mode (simulated data).")
            return self._demo_scan()

        if self.platform == "linux":
            return self._scan_linux()
        if self.platform == "windows":
            return self._scan_windows()

        raise ScanError(
            f"Unsupported platform '{self.platform}'. "
            "Use --demo to try the app without native Wi-Fi tooling."
        )

    # ------------------------------------------------------------------
    # Linux
    # ------------------------------------------------------------------
    def _scan_linux(self) -> list[AccessPoint]:
        """Scan using nmcli, falling back to iwlist if unavailable."""
        try:
            return self._scan_with_nmcli()
        except (FileNotFoundError, ScanError) as exc:
            logger.warning("nmcli scan failed (%s); falling back to iwlist.", exc)
            return self._scan_with_iwlist()

    def _scan_with_nmcli(self) -> list[AccessPoint]:
        cmd = ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,FREQ,SIGNAL,SECURITY", "dev", "wifi", "list"]
        if self.interface:
            cmd += ["ifname", self.interface]

        logger.debug("Executing: %s", " ".join(cmd))
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

        if result.returncode != 0:
            raise ScanError(f"nmcli exited with code {result.returncode}: {result.stderr.strip()}")

        return parse_nmcli_output(result.stdout)

    def _scan_with_iwlist(self) -> list[AccessPoint]:
        interface = self.interface or "wlan0"
        cmd = ["sudo", "iwlist", interface, "scan"]

        logger.debug("Executing: %s", " ".join(cmd))
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except FileNotFoundError as exc:
            raise ScanError("Neither nmcli nor iwlist is available on this system.") from exc

        if result.returncode != 0:
            raise ScanError(f"iwlist exited with code {result.returncode}: {result.stderr.strip()}")

        return parse_iwlist_output(result.stdout)

    # ------------------------------------------------------------------
    # Windows
    # ------------------------------------------------------------------
    def _scan_windows(self) -> list[AccessPoint]:
        cmd = ["netsh", "wlan", "show", "networks", "mode=Bssid"]
        logger.debug("Executing: %s", " ".join(cmd))
        try:
            # netsh emits UTF-8 on modern Windows regardless of the
            # console's active code page. Decoding with the system
            # default (often cp1252) mangles non-breaking spaces used
            # in localized labels (e.g. "SSID 1\xa0:"), which breaks
            # parsing. Force UTF-8 explicitly, with a safe fallback.
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=30,
                encoding="utf-8", errors="replace",
            )
        except FileNotFoundError as exc:
            raise ScanError("netsh is not available on this system.") from exc

        if result.returncode != 0:
            raise ScanError(f"netsh exited with code {result.returncode}: {result.stderr.strip()}")

        return parse_netsh_output(result.stdout)

    # ------------------------------------------------------------------
    # Demo mode (no hardware required)
    # ------------------------------------------------------------------
    def _demo_scan(self) -> list[AccessPoint]:
        """Generate realistic, simulated scan results for demo/testing."""
        time.sleep(1.0)  # simulate scan duration

        sample_networks = [
            ("HomeNetwork_5G", "5G", "WPA3"),
            ("HomeNetwork_2.4G", "2.4G", "WPA2"),
            ("CoffeeShop_Free_WiFi", "2.4G", "Open"),
            ("Office_Guest", "5G", "WPA2"),
            ("Office_Secure", "5G", "WPA3"),
            ("", "2.4G", "WPA2"),  # hidden network
            ("NeighborWifi123", "2.4G", "WEP"),
            ("Airport_Public", "2.4G", "Open"),
            ("SmartHome_IoT", "2.4G", "WPA2"),
            ("Library_Network", "5G", "WPA2"),
        ]

        access_points = []
        for ssid, band, security in sample_networks:
            bssid = ":".join(f"{random.randint(0, 255):02X}" for _ in range(6))
            channel = random.choice([1, 6, 11]) if band == "2.4G" else random.choice([36, 40, 44, 149])
            freq = 2412 + (channel - 1) * 5 if band == "2.4G" else 5000 + channel * 5
            signal = random.randint(-90, -35)

            encryption_map = {
                "Open": "None",
                "WEP": "WEP",
                "WPA": "TKIP",
                "WPA2": "AES/CCMP",
                "WPA3": "SAE",
            }

            access_points.append(
                AccessPoint(
                    ssid=ssid,
                    bssid=bssid,
                    channel=channel,
                    frequency_mhz=freq,
                    signal_dbm=signal,
                    security=security,
                    encryption=encryption_map[security],
                    hidden=not ssid,
                )
            )

        logger.info("Demo scan generated %d simulated access points.", len(access_points))
        return access_points
