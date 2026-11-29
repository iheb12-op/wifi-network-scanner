"""Unit tests for webapp.reports (PDF and HTML generation)."""

from scanner.parser import AccessPoint
from scanner.statistics import compute_statistics
from analytics.channel_analyzer import analyze_channels
from analytics.vendor_analytics import analyze_vendors
from analytics.security_analytics import analyze_security
from analytics.health_score import compute_health_score
from webapp.reports.pdf_report import generate_pdf_report
from webapp.reports.html_report import generate_html_report


def _sample_aps():
    return [
        AccessPoint("Home", "AA:BB:CC:DD:EE:01", 6, 2437, -40, "WPA2", "AES", vendor="TP-Link"),
        AccessPoint("Office", "AA:BB:CC:DD:EE:02", 11, 2462, -60, "WEP", "WEP", vendor="Netgear"),
    ]


def _bundle(aps):
    return (
        compute_statistics(aps),
        analyze_security(aps),
        analyze_vendors(aps),
        analyze_channels(aps),
        compute_health_score(aps),
    )


def test_generate_pdf_report_creates_valid_file(tmp_path):
    aps = _sample_aps()
    stats, security, vendors, channels, health = _bundle(aps)
    output_path = tmp_path / "report.pdf"

    result_path = generate_pdf_report(aps, stats, security, vendors, channels, health, output_path)

    assert result_path.exists()
    assert result_path.stat().st_size > 0
    with open(result_path, "rb") as f:
        assert f.read(4) == b"%PDF"


def test_generate_pdf_report_handles_empty_scan(tmp_path):
    stats, security, vendors, channels, health = _bundle([])
    output_path = tmp_path / "empty_report.pdf"
    result_path = generate_pdf_report([], stats, security, vendors, channels, health, output_path)
    assert result_path.exists()


def test_generate_html_report_creates_valid_file(tmp_path):
    aps = _sample_aps()
    stats, security, vendors, channels, health = _bundle(aps)
    output_path = tmp_path / "report.html"

    result_path = generate_html_report(aps, stats, security, vendors, channels, health, output_path)

    assert result_path.exists()
    content = result_path.read_text(encoding="utf-8")
    assert "<html" in content
    assert "Home" in content or "Office" in content


def test_generate_html_report_embeds_health_score(tmp_path):
    aps = _sample_aps()
    stats, security, vendors, channels, health = _bundle(aps)
    output_path = tmp_path / "report.html"
    generate_html_report(aps, stats, security, vendors, channels, health, output_path)
    content = output_path.read_text(encoding="utf-8")
    assert str(health.overall_score) in content
