"""
Wi-Fi Network Scanner
======================
A passive, defensive-only Wi-Fi network scanning toolkit.

Modules:
    scanner        - OS-level scan execution (nmcli/iwlist/netsh)
    parser         - Raw output parsing into AccessPoint objects
    vendor_lookup  - OUI-based hardware vendor resolution
    statistics     - Scan result aggregation and analysis
    exporter       - CSV/JSON/report export and history tracking
    utils          - Logging, timestamps, and helper functions

This package performs ONLY passive, read-only scanning of publicly
broadcast Wi-Fi information. It does not perform any offensive or
unauthorized network action.
"""

__version__ = "1.0.0"
