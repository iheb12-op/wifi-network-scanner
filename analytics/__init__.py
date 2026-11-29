"""
analytics
=========
Pure, dependency-light analysis functions operating on lists of
AccessPoint objects (or pairs of scans): channel analysis, vendor
statistics, security statistics, duplicate SSID detection, passive
rogue AP heuristics, scan comparison, and the Wi-Fi Health Score.

Every function here is deterministic and side-effect free, which
keeps them easy to unit test and reusable from both the CLI and the
web dashboard / REST API.
"""
