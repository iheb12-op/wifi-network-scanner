"""
pdf_report.py
--------------
Generates a professional PDF report from a scan: cover page,
statistics, charts (rendered as vector drawings), tables, and
security/health recommendations. Uses ReportLab (pure Python,
no external binary dependency).
"""

from __future__ import annotations

from pathlib import Path

from reportlab.graphics.charts.barcharts import VerticalBarChart
from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from analytics.channel_analyzer import ChannelAnalysis
from analytics.health_score import HealthScore
from analytics.security_analytics import SecurityAnalysis
from analytics.vendor_analytics import VendorAnalysis
from scanner.parser import AccessPoint
from scanner.statistics import ScanStatistics
from scanner.utils import current_timestamp

BRAND_COLOR = colors.HexColor("#0d6efd")
DANGER_COLOR = colors.HexColor("#dc3545")
SUCCESS_COLOR = colors.HexColor("#198754")


def _pie_chart(data: dict[str, int], width: int = 300, height: int = 180) -> Drawing:
    """Build a small pie chart Drawing from a label -> count dict."""
    drawing = Drawing(width, height)
    if not data:
        return drawing

    pie = Pie()
    pie.x = 65
    pie.y = 15
    pie.width = 140
    pie.height = 140
    pie.data = list(data.values())
    pie.labels = [f"{k} ({v})" for k, v in data.items()]
    pie.slices.strokeWidth = 0.5

    palette = [BRAND_COLOR, SUCCESS_COLOR, colors.orange, DANGER_COLOR, colors.grey, colors.purple]
    for i in range(len(data)):
        pie.slices[i].fillColor = palette[i % len(palette)]

    drawing.add(pie)
    return drawing


def _bar_chart(data: dict, width: int = 400, height: int = 180, y_label: str = "") -> Drawing:
    """Build a small vertical bar chart Drawing from a label -> value dict."""
    drawing = Drawing(width, height)
    if not data:
        return drawing

    chart = VerticalBarChart()
    chart.x = 40
    chart.y = 20
    chart.width = width - 60
    chart.height = height - 40
    chart.data = [list(data.values())]
    chart.categoryAxis.categoryNames = [str(k) for k in data.keys()]
    chart.bars[0].fillColor = BRAND_COLOR
    chart.valueAxis.valueMin = 0

    drawing.add(chart)
    return drawing


def generate_pdf_report(
    access_points: list[AccessPoint],
    stats: ScanStatistics,
    security: SecurityAnalysis,
    vendors: VendorAnalysis,
    channels: ChannelAnalysis,
    health: HealthScore,
    output_path: Path | str,
) -> Path:
    """
    Generate a full PDF report and write it to output_path.

    Args:
        access_points: The scan's access points.
        stats: Basic scan statistics (from scanner.statistics).
        security: Security analysis result.
        vendors: Vendor analysis result.
        channels: Channel analysis result.
        health: Wi-Fi Health Score result.
        output_path: Where to write the PDF file.

    Returns:
        The Path to the written PDF file.
    """
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(
        str(output_path), pagesize=A4,
        topMargin=2 * cm, bottomMargin=2 * cm, leftMargin=2 * cm, rightMargin=2 * cm,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CoverTitle", parent=styles["Title"], fontSize=28, textColor=BRAND_COLOR, spaceAfter=12,
    )
    subtitle_style = ParagraphStyle(
        "CoverSubtitle", parent=styles["Normal"], fontSize=14, textColor=colors.grey,
    )
    heading_style = ParagraphStyle(
        "SectionHeading", parent=styles["Heading2"], textColor=BRAND_COLOR, spaceBefore=16, spaceAfter=8,
    )

    story = []

    # --- Cover page ---
    story.append(Spacer(1, 5 * cm))
    story.append(Paragraph("Wi-Fi Network Analyzer", title_style))
    story.append(Paragraph("Scan Report", subtitle_style))
    story.append(Spacer(1, 1 * cm))
    story.append(Paragraph(f"Generated: {current_timestamp()}", styles["Normal"]))
    story.append(Paragraph(f"Networks analyzed: {stats.total_networks}", styles["Normal"]))
    story.append(Spacer(1, 1 * cm))
    story.append(
        Paragraph(
            f"<b>Wi-Fi Health Score: {health.overall_score}/100</b>",
            ParagraphStyle("HealthCover", parent=styles["Normal"], fontSize=18, textColor=BRAND_COLOR),
        )
    )
    story.append(PageBreak())

    # --- Summary statistics ---
    story.append(Paragraph("Summary Statistics", heading_style))
    summary_data = [
        ["Metric", "Value"],
        ["Total Networks", str(stats.total_networks)],
        ["Open Networks", str(stats.open_networks)],
        ["Hidden Networks", str(stats.hidden_networks)],
        ["Strongest Signal", f"{stats.strongest_signal} dBm"],
        ["Weakest Signal", f"{stats.weakest_signal} dBm"],
    ]
    summary_table = Table(summary_data, colWidths=[8 * cm, 6 * cm])
    summary_table.setStyle(_table_style())
    story.append(summary_table)

    # --- Health score breakdown ---
    story.append(Paragraph("Wi-Fi Health Score Breakdown", heading_style))
    health_data = [
        ["Component", "Score"],
        ["Overall", f"{health.overall_score}/100"],
        ["Channel Congestion", f"{health.channel_score}/100"],
        ["Signal Quality", f"{health.signal_score}/100"],
        ["Security Level", f"{health.security_score}/100"],
        ["Network Overlap", f"{health.overlap_score}/100"],
    ]
    health_table = Table(health_data, colWidths=[8 * cm, 6 * cm])
    health_table.setStyle(_table_style())
    story.append(health_table)
    story.append(Spacer(1, 0.3 * cm))
    for rec in health.recommendations:
        story.append(Paragraph(f"&bull; {rec}", styles["Normal"]))

    # --- Security analysis ---
    story.append(Paragraph("Security Analysis", heading_style))
    if security.security_counts:
        story.append(_pie_chart(security.security_counts))
    for rec in security.recommendations:
        story.append(Paragraph(f"&bull; {rec}", styles["Normal"]))

    # --- Vendor analysis ---
    story.append(Paragraph("Vendor Analysis", heading_style))
    if vendors.vendor_counts:
        story.append(_bar_chart(vendors.vendor_counts))
    story.append(Paragraph(f"Total distinct vendors detected: {vendors.total_vendors}", styles["Normal"]))

    # --- Channel analysis ---
    story.append(Paragraph("Channel Analysis", heading_style))
    if channels.channel_utilization:
        story.append(_bar_chart({f"Ch {k}": v for k, v in channels.channel_utilization.items()}))
    story.append(
        Paragraph(
            f"Recommended channel: <b>{channels.recommended_channel} "
            f"({channels.recommended_band})</b>",
            styles["Normal"],
        )
    )

    # --- Top networks table ---
    story.append(PageBreak())
    story.append(Paragraph("Top Networks by Signal Strength", heading_style))
    top_data = [["SSID", "BSSID", "Channel", "Signal (dBm)", "Security"]]
    for ap in stats.top_networks:
        top_data.append(
            [ap.ssid or "<Hidden>", ap.bssid, str(ap.channel), str(ap.signal_dbm), ap.security]
        )
    top_table = Table(top_data, colWidths=[4 * cm, 4 * cm, 2.2 * cm, 2.8 * cm, 3 * cm])
    top_table.setStyle(_table_style())
    story.append(top_table)

    doc.build(story)
    return output_path


def _table_style() -> TableStyle:
    return TableStyle(
        [
            ("BACKGROUND", (0, 0), (-1, 0), BRAND_COLOR),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.lightgrey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f7fa")]),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]
    )
