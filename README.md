# 📡 Wi-Fi Network Scanner

A passive, **defensive-only** Wi-Fi network discovery and analysis tool built in Python. It scans for nearby wireless access points using standard operating-system networking utilities, then presents the results in a colorized CLI with statistics, filtering, and CSV/JSON export.

Built as a portfolio project to demonstrate practical skills in network engineering, secure Python development, and clean software architecture.

---

## ⚠️ Disclaimer

This project is intended **strictly for educational purposes and authorized network auditing** (e.g., scanning your own home or lab network, or a network you have explicit permission to assess).

It reads **only information that access points already broadcast publicly** (SSID, BSSID, channel, signal strength, security type) using standard OS networking tools (`nmcli`, `iwlist`, `netsh`).

This tool **does not and will not**:
- Crack, brute-force, or recover Wi-Fi passwords
- Perform deauthentication or jamming attacks
- Inject packets or set up rogue/fake access points
- Access or decrypt any traffic

Always comply with local laws and only scan networks you own or are authorized to assess.

---

## ✨ Features

### Core Scanning
- Detects all nearby Wi-Fi networks (passive scan)
- SSID, BSSID (MAC address), channel, and frequency
- Signal strength (RSSI in dBm) and signal quality (%)
- Security type detection: Open, WEP, WPA, WPA2, WPA3
- Encryption cipher detail (e.g., AES/CCMP, TKIP, SAE)
- Hidden network detection
- Vendor identification via offline OUI (MAC prefix) lookup
- Duplicate access point de-duplication

### Analysis & Filtering
- Sort networks by signal strength
- Filter to open (unencrypted) networks only
- Automatic scan statistics: AP count, open/hidden counts, strongest/weakest signal, channel distribution, security type distribution
- Auto-generated human-readable summary report per scan

### Data Management
- Export results to **CSV**
- Export results to **JSON**
- Persistent scan history log (JSON Lines) for trend tracking over time
- Timestamped reports saved under `reports/`

### CLI Experience
- Colorized terminal output (color-coded by security type)
- Animated progress bar during scans
- Interactive menu **and** scriptable command-line flags
- `--demo` mode: run the full app with realistic simulated data — no Wi-Fi adapter required (great for testing, CI, or trying the app out)

---

## 🖥️ Installation

### Requirements
- Python 3.10+
- Linux (uses `nmcli`, falls back to `iwlist`) or Windows (uses `netsh`)
- On Linux, [NetworkManager](https://networkmanager.dev/) (`nmcli`) is recommended

### Setup

```bash
# Clone the repository
git clone https://github.com/yourusername/wifi-network-scanner.git
cd wifi-network-scanner

# Create a virtual environment (recommended)
python3 -m venv venv
source venv/bin/activate      # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt
```

---

## 🚀 Usage

### Interactive Mode

```bash
python3 main.py
```

Launches the menu-driven CLI:

```
==========================================
 Wi-Fi Network Scanner
==========================================

 1. Scan Networks
 2. Show Statistics
 3. Export CSV
 4. Export JSON
 5. View Previous Reports
 6. Exit
```

### Command-Line Mode

```bash
# Run a single scan and print results
python3 main.py --scan

# Try it out without Wi-Fi hardware (simulated data)
python3 main.py --demo --scan

# Scan and export directly to CSV or JSON
python3 main.py --scan --export csv
python3 main.py --scan --export json

# Show only open (unencrypted) networks
python3 main.py --scan --open-only

# Specify a wireless interface (Linux)
python3 main.py --scan --interface wlan0

# Verbose logging
python3 main.py --scan --verbose
```

Full option list: `python3 main.py --help`

---

## 📸 Example Output

**Terminal scanning:**

![Terminal Scanning](screenshots/01_terminal_scanning.png)

**Detected networks:**

![Detected Networks](screenshots/02_detected_networks.png)

**Statistics page:**

![Statistics](screenshots/03_statistics.png)

**CSV export:**

![CSV Export](screenshots/04_csv_export.png)

**JSON export:**

![JSON Export](screenshots/05_json_export.png)

---

## 📁 Project Structure

```
wifi-network-scanner/
│
├── scanner/
│   ├── __init__.py
│   ├── scanner.py        # OS-level scan execution (nmcli / iwlist / netsh)
│   ├── parser.py          # Raw output parsing → AccessPoint objects
│   ├── vendor_lookup.py   # Offline OUI-based vendor resolution
│   ├── exporter.py        # CSV / JSON export + scan history
│   ├── statistics.py      # Scan aggregation & analysis
│   └── utils.py           # Logging, timestamps, helpers
│
├── reports/                # Generated scan reports, CSV/JSON, history log
├── screenshots/             # Example output screenshots
├── tests/                   # Pytest unit tests
├── requirements.txt
├── README.md
├── LICENSE
└── main.py                  # CLI entry point
```

---

## 🧰 Technologies Used

| Purpose            | Library / Tool          |
|---------------------|--------------------------|
| CLI arguments       | `argparse`               |
| Terminal colors     | `colorama`                |
| Table formatting    | `tabulate`                |
| Data export/analysis| `pandas`, `csv`, `json`  |
| Timestamps          | `datetime`                 |
| OS scan commands    | `subprocess` (`nmcli` / `iwlist` / `netsh`) |
| Logging             | `logging`                  |
| Testing             | `pytest`                    |
| Web dashboard       | `flask`, Bootstrap 5, Chart.js |
| Persistence         | `sqlite3`                    |
| Scheduled scans     | `apscheduler`                |
| PDF reports         | `reportlab`                  |
| Interactive maps    | `folium`                     |

---

## 🧪 Testing

103 unit and integration tests cover the CLI scanner (parsing, statistics,
vendor lookup, export), every analytics module (channel/vendor/security
analysis, duplicate & rogue-AP detection, scan comparison, health score),
the SQLite persistence layer, notification generation, PDF/HTML report
generation, and the Flask REST API.

```bash
pip install -r requirements.txt
pytest tests/ -v
```

---

## 📊 Report Example

Every scan automatically generates a plain-text summary report under `reports/`:

```
==================================================
 Wi-Fi Network Scan Report
==================================================
Date/Time:          2026-07-11 18:05:58
Total Networks:     10
Open Networks:      2
Hidden Networks:    1
Strongest Signal:   -50 dBm
Weakest Signal:     -89 dBm

Channel Usage:
  Channel   1: # (1)
  Channel   6: ## (2)
  Channel  11: ### (3)
  Channel  36: # (1)
  Channel  44: ### (3)

Security Type Distribution:
  WPA3      : 2
  WPA2      : 5
  WEP       : 1
  Open      : 2

Top Networks by Signal Strength:
   1. HomeNetwork_5G            52:D8:7C:E8:4C:D4  -50 dBm  WPA3
   2. HomeNetwork_2.4G          61:7D:3A:A4:BC:B8  -50 dBm  WPA2
   ...
```

---

## 🚀 Enterprise Extension: Wi-Fi Network Analyzer & Monitoring Platform

On top of the original CLI, this project now includes a full **web-based
analysis and monitoring platform** (Flask + SQLite + Bootstrap 5), added
without changing any existing CLI behavior. Launch it with:

```bash
python3 main.py --web --demo          # try it with simulated data
python3 main.py --web                 # scan your real network
python3 main.py --web --port 8080     # custom port
```

Then open **http://127.0.0.1:5000** (or your chosen port) in a browser.

### Platform Architecture

```
wifi-network-scanner/
├── scanner/            # Original CLI scanning engine (unchanged)
├── analytics/          # Pure analysis functions, reusable by CLI/web/API
│   ├── channel_analyzer.py     # Channel occupancy, congestion, recommendation
│   ├── vendor_analytics.py     # Vendor distribution statistics
│   ├── security_analytics.py   # Security-type stats & recommendations
│   ├── duplicate_detector.py   # Duplicate SSID grouping
│   ├── rogue_ap_detector.py    # Passive rogue-AP heuristics (no attacks)
│   ├── scan_comparator.py      # New/missing/changed networks between scans
│   └── health_score.py         # 0-100 Wi-Fi Health Score
├── webapp/
│   ├── app.py                  # Flask application factory
│   ├── database.py             # SQLite persistence (scans, notifications, config)
│   ├── scheduler.py            # Automatic scheduled scans (APScheduler)
│   ├── notifications.py        # Turns scan comparisons into notification events
│   ├── analysis_bundle.py      # Runs all analytics for a scan in one call
│   ├── api.py                  # REST API blueprint
│   ├── views.py                # Dashboard page routes
│   ├── reports/
│   │   ├── pdf_report.py       # Professional PDF report (ReportLab)
│   │   └── html_report.py      # Standalone interactive HTML report
│   ├── templates/               # Bootstrap 5 dashboard (dark/light mode)
│   └── static/                  # CSS + vanilla JS (Chart.js, no build step)
└── reports_output/              # Generated PDF/HTML reports
```

### Enterprise Features

| Feature | Where |
|---|---|
| **Interactive dashboard** — cards, charts, responsive tables, dark/light mode | `/` |
| **Live signal monitoring** — per-AP signal history chart, auto-updates after each scan | `/` |
| **Channel Analyzer** — most/least used channel, congestion score, auto-recommendation | `/` + `/api/channels` |
| **Vendor Analytics** — AP counts & percentages by manufacturer | `/` + `/api/vendors` |
| **Security Analytics** — Open/WEP/WPA/WPA2/WPA3 breakdown + recommendations | `/` + `/api/security` |
| **Duplicate SSID Detection** — groups + vendor/security mismatch flags | `/api/duplicates` |
| **Passive Rogue AP Detection** — heuristics only, never offensive | `/` (warnings banner) + `/api/rogue-warnings` |
| **Scan Comparison** — new/missing networks, signal/channel/security changes | `/history` |
| **Automatic Scheduled Scans** — every 1/5/10/30/60 min, saved to DB | `/config` |
| **Notifications** — new/disappeared network, signal/security change alerts | bell icon, all pages |
| **PDF Report Generator** — cover page, stats, charts, recommendations | `/reports` |
| **HTML Report** — standalone interactive report, works offline | `/reports` |
| **Advanced Search** — SSID / BSSID / vendor / security, live filtering | `/` table |
| **Advanced Filters** — by security type (Open/WPA2/WPA3/...) | `/` table |
| **Advanced Sorting** — signal, SSID, channel, vendor | `/` table |
| **Network Statistics** — averages, extremes, distributions | `/api/stats` |
| **Wi-Fi Health Score** — 0-100 composite score + sub-scores + recommendations | `/` + `/api/health` |
| **Interactive Wi-Fi Map** — Folium map for GPS-tagged APs (optional field) | `/map` |
| **REST API** — full JSON API for every feature above | `/api/*` (see below) |
| **Scan History Dashboard** — timeline + network-count evolution chart | `/history` |
| **Configuration Panel** — scan interval, export folder, theme, language | `/config` |
| **Logging System** — INFO/WARNING/ERROR/DEBUG, file + console | `reports/scanner.log` |
| **Export Improvements** — CSV, JSON, PDF, HTML | `/reports` + `/api/reports/*` |

### REST API Reference

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/api/scan` | Run a new scan now, persist it, return full analysis |
| `GET` | `/api/scan/latest` | Latest saved scan + full analysis |
| `GET` | `/api/scans` | Scan history metadata (`?limit=`) |
| `GET` | `/api/scans/<id>` | Full analysis for one historical scan |
| `GET` | `/api/scans/network-count-history` | Time series for evolution charts |
| `GET` | `/api/signal-history/<bssid>` | Historical signal readings for one AP |
| `GET` | `/api/stats` \| `/vendors` \| `/security` \| `/channels` \| `/duplicates` \| `/rogue-warnings` \| `/health` | Individual analytics |
| `GET` | `/api/compare?old=<id>&new=<id>` | Compare two scans (defaults to last two) |
| `GET` | `/api/notifications` | Recent notifications (`?unread_only=true`) |
| `POST` | `/api/notifications/mark-read` | Mark all notifications as read |
| `GET`/`POST` | `/api/config` | Read / update configuration |
| `GET` | `/api/reports/pdf` \| `/reports/html` | Download generated report |
| `GET` | `/api/map` | Folium map HTML (GPS-tagged APs only) |

### Notes on scope

- **Rogue AP detection is heuristic and passive only.** It flags patterns
  (same SSID with different vendor/security, unexpected BSSID changes) as
  *possible* signals worth investigating manually — it never takes any
  offensive action.
- **GPS/map data is optional.** Standard OS Wi-Fi scans (`nmcli`/`netsh`/
  `iwlist`) don't provide location; the `latitude`/`longitude` fields on
  `AccessPoint` exist for setups that pair scanning with an external GPS
  source (e.g. wardriving-style surveys with consent).
- The original CLI (`python3 main.py`) is **fully unchanged** — the
  platform is purely additive and shares the same underlying scanner and
  data model.

---

## 🔭 Future Improvements

- [ ] Full IEEE OUI database integration for broader vendor coverage
- [ ] WebSocket-based push updates (replace polling for live monitoring)
- [ ] Packaged as a pip-installable CLI + platform (`pipx install wifi-analyzer`)
- [ ] Multi-user auth & role-based access for the dashboard
- [ ] Native mobile GPS companion app for wardriving-style mapping
- [ ] Dockerfile / docker-compose for one-command deployment

---

## 📄 License

This project is licensed under the [MIT License](LICENSE).

---

## 🛡️ Security & Ethics

This project was built with defensive security principles in mind: passive collection only, no exploitation capability, and clear documentation of scope and limitations. It is meant to demonstrate secure coding practices and network engineering fundamentals — not to provide any offensive capability.
