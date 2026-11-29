"""
html_report.py
----------------
Generates a standalone, self-contained interactive HTML report
(charts via Chart.js CDN, no server required to view it) summarizing
a scan: statistics, security/vendor/channel breakdowns, and the top
networks table.
"""

from __future__ import annotations

import json
from pathlib import Path

from analytics.channel_analyzer import ChannelAnalysis
from analytics.health_score import HealthScore
from analytics.security_analytics import SecurityAnalysis
from analytics.vendor_analytics import VendorAnalysis
from scanner.parser import AccessPoint
from scanner.statistics import ScanStatistics
from scanner.utils import current_timestamp

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Wi-Fi Scan Report - {timestamp}</title>
<script src="https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.4/chart.umd.min.js"></script>
<style>
  :root {{
    --brand: #0d6efd;
    --bg: #0f1115;
    --card-bg: #171a21;
    --text: #e8e8ea;
    --muted: #9aa0ac;
    --border: #262b35;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    margin: 0;
    padding: 32px;
  }}
  h1 {{ color: var(--brand); margin-bottom: 4px; }}
  .subtitle {{ color: var(--muted); margin-bottom: 24px; }}
  .grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
    gap: 16px;
    margin-bottom: 24px;
  }}
  .card {{
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 12px;
    padding: 20px;
  }}
  .card h3 {{ margin-top: 0; color: var(--muted); font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; }}
  .card .value {{ font-size: 32px; font-weight: 700; }}
  .health-score {{ font-size: 48px; font-weight: 800; color: var(--brand); }}
  table {{ width: 100%; border-collapse: collapse; margin-top: 12px; }}
  th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--border); font-size: 14px; }}
  th {{ color: var(--muted); font-weight: 600; }}
  .badge {{ padding: 2px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; }}
  .badge-open {{ background: #dc354533; color: #ff6b7a; }}
  .badge-wep {{ background: #dc354533; color: #ff6b7a; }}
  .badge-wpa {{ background: #ffc10733; color: #ffca2c; }}
  .badge-wpa2 {{ background: #19875433; color: #4ade80; }}
  .badge-wpa3 {{ background: #19875433; color: #4ade80; }}
  .recommendations li {{ margin-bottom: 6px; color: var(--text); }}
  canvas {{ max-height: 260px; }}
  section {{ margin-bottom: 32px; }}
  section h2 {{ color: var(--brand); border-bottom: 1px solid var(--border); padding-bottom: 8px; }}
</style>
</head>
<body>

<h1>Wi-Fi Network Scan Report</h1>
<div class="subtitle">Generated {timestamp} &middot; {network_count} networks analyzed</div>

<div class="grid">
  <div class="card">
    <h3>Wi-Fi Health Score</h3>
    <div class="health-score">{health_score}/100</div>
  </div>
  <div class="card">
    <h3>Total Networks</h3>
    <div class="value">{total_networks}</div>
  </div>
  <div class="card">
    <h3>Open Networks</h3>
    <div class="value">{open_networks}</div>
  </div>
  <div class="card">
    <h3>Hidden Networks</h3>
    <div class="value">{hidden_networks}</div>
  </div>
</div>

<section>
  <h2>Health Score Breakdown</h2>
  <canvas id="healthChart"></canvas>
  <ul class="recommendations">{health_recommendations}</ul>
</section>

<section>
  <h2>Security Distribution</h2>
  <canvas id="securityChart"></canvas>
  <ul class="recommendations">{security_recommendations}</ul>
</section>

<section>
  <h2>Vendor Distribution</h2>
  <canvas id="vendorChart"></canvas>
</section>

<section>
  <h2>Channel Utilization</h2>
  <canvas id="channelChart"></canvas>
  <p>Recommended channel: <b>{recommended_channel} ({recommended_band})</b></p>
</section>

<section>
  <h2>Top Networks by Signal Strength</h2>
  <table>
    <thead><tr><th>SSID</th><th>BSSID</th><th>Channel</th><th>Signal</th><th>Security</th><th>Vendor</th></tr></thead>
    <tbody>{top_networks_rows}</tbody>
  </table>
</section>

<script>
const healthData = {health_json};
const securityData = {security_json};
const vendorData = {vendor_json};
const channelData = {channel_json};

new Chart(document.getElementById('healthChart'), {{
  type: 'radar',
  data: {{
    labels: Object.keys(healthData),
    datasets: [{{ label: 'Score', data: Object.values(healthData), backgroundColor: '#0d6efd55', borderColor: '#0d6efd' }}]
  }},
  options: {{ scales: {{ r: {{ min: 0, max: 100, ticks: {{ color: '#9aa0ac' }}, grid: {{ color: '#262b35' }} }} }},
    plugins: {{ legend: {{ labels: {{ color: '#e8e8ea' }} }} }} }}
}});

new Chart(document.getElementById('securityChart'), {{
  type: 'pie',
  data: {{
    labels: Object.keys(securityData),
    datasets: [{{ data: Object.values(securityData), backgroundColor: ['#dc3545','#ffc107','#0d6efd','#198754','#20c997','#6c757d'] }}]
  }},
  options: {{ plugins: {{ legend: {{ labels: {{ color: '#e8e8ea' }} }} }} }}
}});

new Chart(document.getElementById('vendorChart'), {{
  type: 'bar',
  data: {{
    labels: Object.keys(vendorData),
    datasets: [{{ label: 'Access Points', data: Object.values(vendorData), backgroundColor: '#0d6efd' }}]
  }},
  options: {{ scales: {{ x: {{ ticks: {{ color: '#9aa0ac' }}, grid: {{ color: '#262b35' }} }},
    y: {{ ticks: {{ color: '#9aa0ac' }}, grid: {{ color: '#262b35' }} }} }},
    plugins: {{ legend: {{ display: false }} }} }}
}});

new Chart(document.getElementById('channelChart'), {{
  type: 'bar',
  data: {{
    labels: Object.keys(channelData),
    datasets: [{{ label: 'Networks', data: Object.values(channelData), backgroundColor: '#198754' }}]
  }},
  options: {{ scales: {{ x: {{ ticks: {{ color: '#9aa0ac' }}, grid: {{ color: '#262b35' }} }},
    y: {{ ticks: {{ color: '#9aa0ac' }}, grid: {{ color: '#262b35' }} }} }},
    plugins: {{ legend: {{ display: false }} }} }}
}});
</script>

</body>
</html>
"""

SECURITY_BADGE_CLASS = {
    "Open": "badge-open",
    "WEP": "badge-wep",
    "WPA": "badge-wpa",
    "WPA2": "badge-wpa2",
    "WPA3": "badge-wpa3",
}


def generate_html_report(
    access_points: list[AccessPoint],
    stats: ScanStatistics,
    security: SecurityAnalysis,
    vendors: VendorAnalysis,
    channels: ChannelAnalysis,
    health: HealthScore,
    output_path: Path | str,
) -> Path:
    """
    Generate a standalone interactive HTML report and write it to disk.

    Args:
        access_points: The scan's access points.
        stats: Basic scan statistics.
        security: Security analysis result.
        vendors: Vendor analysis result.
        channels: Channel analysis result.
        health: Wi-Fi Health Score result.
        output_path: Where to write the HTML file.

    Returns:
        The Path to the written HTML file.
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    health_dict = {
        "Overall": health.overall_score,
        "Channel": health.channel_score,
        "Signal": health.signal_score,
        "Security": health.security_score,
        "Overlap": health.overlap_score,
    }

    channel_dict = {f"Ch {k}": v for k, v in channels.channel_utilization.items()}

    top_rows = ""
    for ap in stats.top_networks:
        badge_class = SECURITY_BADGE_CLASS.get(ap.security, "badge-wpa2")
        top_rows += (
            f"<tr><td>{ap.ssid or '&lt;Hidden&gt;'}</td><td>{ap.bssid}</td>"
            f"<td>{ap.channel}</td><td>{ap.signal_dbm} dBm ({ap.signal_quality_percent}%)</td>"
            f"<td><span class='badge {badge_class}'>{ap.security}</span></td>"
            f"<td>{ap.vendor}</td></tr>\n"
        )

    health_recs = "".join(f"<li>{r}</li>" for r in health.recommendations)
    security_recs = "".join(f"<li>{r}</li>" for r in security.recommendations)

    html = TEMPLATE.format(
        timestamp=current_timestamp(),
        network_count=len(access_points),
        health_score=health.overall_score,
        total_networks=stats.total_networks,
        open_networks=stats.open_networks,
        hidden_networks=stats.hidden_networks,
        health_recommendations=health_recs,
        security_recommendations=security_recs,
        recommended_channel=channels.recommended_channel,
        recommended_band=channels.recommended_band,
        top_networks_rows=top_rows,
        health_json=json.dumps(health_dict),
        security_json=json.dumps(security.security_counts),
        vendor_json=json.dumps(vendors.vendor_counts),
        channel_json=json.dumps(channel_dict),
    )

    output_path.write_text(html, encoding="utf-8")
    return output_path
