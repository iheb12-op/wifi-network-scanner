#!/usr/bin/env python3
"""
Wi-Fi Network Scanner
======================
A passive, defensive-only CLI tool for discovering and analyzing
nearby Wi-Fi networks using publicly broadcast information.

DISCLAIMER: This tool is for educational and authorized network
auditing purposes only. It performs no attacks, cracking, packet
injection, or deauthentication. See README.md for full details.

Usage:
    python main.py                 # launch interactive menu
    python main.py --scan          # run a single scan and print results
    python main.py --demo          # run in demo mode (no Wi-Fi hardware needed)
    python main.py --export csv    # scan and export directly to CSV
    python main.py --export json   # scan and export directly to JSON
"""

from __future__ import annotations

import argparse
import sys
import time

from colorama import Fore, Style, init as colorama_init
from tabulate import tabulate

from scanner.scanner import WifiScanner, ScanError
from scanner.statistics import (
    compute_statistics,
    sort_by_signal,
    filter_open_networks,
    deduplicate,
)
from scanner.exporter import (
    export_to_csv,
    export_to_json,
    export_summary_report,
    append_to_history,
    load_history,
)
from scanner.utils import setup_logging
from scanner.parser import AccessPoint

colorama_init(autoreset=True)

BANNER = f"""{Fore.CYAN}{Style.BRIGHT}
==========================================
 Wi-Fi Network Scanner
==========================================
{Style.RESET_ALL}"""

MENU = f"""{Fore.CYAN}
 1. Scan Networks
 2. Show Statistics
 3. Export CSV
 4. Export JSON
 5. View Previous Reports
 6. Exit
{Style.RESET_ALL}"""

SECURITY_COLORS = {
    "Open": Fore.RED,
    "WEP": Fore.RED,
    "WPA": Fore.YELLOW,
    "WPA2": Fore.GREEN,
    "WPA3": Fore.GREEN + Style.BRIGHT,
    "Unknown": Fore.WHITE,
}


def colorize_security(security: str) -> str:
    """Wrap a security label in the appropriate colorama color."""
    color = SECURITY_COLORS.get(security, Fore.WHITE)
    return f"{color}{security}{Style.RESET_ALL}"


def print_progress_bar(duration: float = 1.5, steps: int = 20) -> None:
    """Render a simple text progress bar while a scan is 'in progress'."""
    sys.stdout.write(f"{Fore.CYAN}Scanning: [{Style.RESET_ALL}")
    sys.stdout.flush()
    for _ in range(steps):
        time.sleep(duration / steps)
        sys.stdout.write(f"{Fore.GREEN}#{Style.RESET_ALL}")
        sys.stdout.flush()
    print(f"{Fore.CYAN}]{Style.RESET_ALL} Done.\n")


def print_networks_table(access_points: list[AccessPoint]) -> None:
    """Print a colorized, formatted table of access points."""
    if not access_points:
        print(f"{Fore.YELLOW}No networks found.{Style.RESET_ALL}")
        return

    rows = []
    for ap in access_points:
        name = ap.ssid if ap.ssid else f"{Fore.MAGENTA}<Hidden>{Style.RESET_ALL}"
        rows.append(
            [
                name,
                ap.bssid,
                ap.channel,
                f"{ap.frequency_mhz} MHz",
                f"{ap.signal_dbm} dBm ({ap.signal_quality_percent}%)",
                colorize_security(ap.security),
                ap.vendor,
            ]
        )

    headers = ["SSID", "BSSID", "Ch", "Frequency", "Signal", "Security", "Vendor"]
    print(tabulate(rows, headers=headers, tablefmt="rounded_grid"))


def print_statistics(access_points: list[AccessPoint]) -> None:
    """Compute and print scan statistics."""
    stats = compute_statistics(access_points)
    print(f"\n{Fore.CYAN}{Style.BRIGHT}--- Scan Statistics ---{Style.RESET_ALL}")
    print(f"Total Networks   : {stats.total_networks}")
    print(f"Open Networks    : {Fore.RED}{stats.open_networks}{Style.RESET_ALL}")
    print(f"Hidden Networks  : {Fore.MAGENTA}{stats.hidden_networks}{Style.RESET_ALL}")
    print(f"Strongest Signal : {Fore.GREEN}{stats.strongest_signal} dBm{Style.RESET_ALL}")
    print(f"Weakest Signal   : {Fore.YELLOW}{stats.weakest_signal} dBm{Style.RESET_ALL}")
    print(f"\n{Fore.CYAN}Channel Distribution:{Style.RESET_ALL}")
    for channel, count in stats.channel_distribution.items():
        print(f"  Channel {channel:>3}: {'#' * count} ({count})")
    print()


def run_scan(scanner: WifiScanner) -> list[AccessPoint]:
    """Run a scan with a progress bar and return sorted, deduplicated results."""
    print_progress_bar()
    try:
        access_points = scanner.scan()
    except ScanError as exc:
        print(f"{Fore.RED}Scan failed: {exc}{Style.RESET_ALL}")
        return []

    access_points = deduplicate(access_points)
    access_points = sort_by_signal(access_points)
    return access_points


def interactive_menu(scanner: WifiScanner) -> None:
    """Run the interactive CLI menu loop."""
    last_scan: list[AccessPoint] = []

    print(BANNER)
    while True:
        print(MENU)
        choice = input("Select an option: ").strip()

        if choice == "1":
            last_scan = run_scan(scanner)
            print_networks_table(last_scan)

        elif choice == "2":
            if not last_scan:
                print(f"{Fore.YELLOW}Run a scan first (option 1).{Style.RESET_ALL}")
            else:
                print_statistics(last_scan)

        elif choice == "3":
            if not last_scan:
                print(f"{Fore.YELLOW}Run a scan first (option 1).{Style.RESET_ALL}")
            else:
                path = export_to_csv(last_scan)
                print(f"{Fore.GREEN}Exported to {path}{Style.RESET_ALL}")

        elif choice == "4":
            if not last_scan:
                print(f"{Fore.YELLOW}Run a scan first (option 1).{Style.RESET_ALL}")
            else:
                path = export_to_json(last_scan)
                print(f"{Fore.GREEN}Exported to {path}{Style.RESET_ALL}")

        elif choice == "5":
            history = load_history()
            if not history:
                print(f"{Fore.YELLOW}No previous scan history found.{Style.RESET_ALL}")
            else:
                rows = [
                    [h["timestamp"], h["network_count"]]
                    for h in history[-10:]
                ]
                print(tabulate(rows, headers=["Timestamp", "Networks Found"], tablefmt="rounded_grid"))

        elif choice == "6":
            print(f"{Fore.CYAN}Goodbye!{Style.RESET_ALL}")
            break

        else:
            print(f"{Fore.RED}Invalid option. Please choose 1-6.{Style.RESET_ALL}")


def build_arg_parser() -> argparse.ArgumentParser:
    """Construct the CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Wi-Fi Network Scanner - passive, defensive-only scanning tool."
    )
    parser.add_argument("--scan", action="store_true", help="Run a single scan and print results.")
    parser.add_argument("--demo", action="store_true", help="Use simulated demo data (no Wi-Fi hardware needed).")
    parser.add_argument("--interface", type=str, default=None, help="Wireless interface to use (Linux only).")
    parser.add_argument("--export", choices=["csv", "json"], help="Scan once and export directly.")
    parser.add_argument("--open-only", action="store_true", help="Show only open (unencrypted) networks.")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose (DEBUG) console logging.")
    parser.add_argument(
        "--web", action="store_true",
        help="Launch the enterprise web dashboard (Flask) instead of the CLI.",
    )
    parser.add_argument("--host", type=str, default="127.0.0.1", help="Web dashboard host (with --web).")
    parser.add_argument("--port", type=int, default=5000, help="Web dashboard port (with --web).")
    return parser


def main() -> None:
    """Application entry point."""
    args = build_arg_parser().parse_args()
    setup_logging(verbose=args.verbose)

    if args.web:
        from webapp.app import create_app

        app = create_app(demo=args.demo, interface=args.interface)
        print(f"{Fore.CYAN}{Style.BRIGHT}Wi-Fi Network Analyzer dashboard running at "
              f"http://{args.host}:{args.port}{Style.RESET_ALL}")
        app.run(host=args.host, port=args.port, debug=False)
        return

    scanner = WifiScanner(interface=args.interface, demo=args.demo)

    if args.scan or args.export:
        access_points = run_scan(scanner)
        if args.open_only:
            access_points = filter_open_networks(access_points)

        print_networks_table(access_points)

        if access_points:
            stats = compute_statistics(access_points)
            append_to_history(access_points, stats)
            export_summary_report(stats)

        if args.export == "csv":
            path = export_to_csv(access_points)
            print(f"{Fore.GREEN}Exported to {path}{Style.RESET_ALL}")
        elif args.export == "json":
            path = export_to_json(access_points)
            print(f"{Fore.GREEN}Exported to {path}{Style.RESET_ALL}")
        return

    interactive_menu(scanner)


if __name__ == "__main__":
    main()
