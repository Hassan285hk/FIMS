"""CSV and PDF report generation for FIMS."""

import csv
import io
import os
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

import config
from core.scanner import get_dashboard_stats
from database.database import get_connection, local_now_str, log_activity


def _fetch_report_data(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Gather all required metrics, folders, alerts, and activity for reporting."""
    stats = get_dashboard_stats(db_path=db_path)
    with get_connection(db_path) as conn:
        folders = [
            dict(r)
            for r in conn.execute(
                "SELECT id, name, path, file_count, monitoring_status, baseline_created_at, last_scan_at FROM monitored_folders ORDER BY id"
            ).fetchall()
        ]
        alerts = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, event_type, file_name, file_path, severity, status, previous_hash, current_hash, detected_at
                FROM security_events
                ORDER BY id DESC
                LIMIT 50
                """
            ).fetchall()
        ]
        activities = [
            dict(r)
            for r in conn.execute(
                "SELECT id, action, category, message, timestamp FROM activity_logs ORDER BY id DESC LIMIT 30"
            ).fetchall()
        ]

    return {
        "generated_at": local_now_str(),
        "stats": stats,
        "folders": folders,
        "alerts": alerts,
        "activities": activities,
    }


def generate_csv_report(db_path: Optional[str] = None) -> bytes:
    """Generate a structured CSV report containing summary, folders, and security events."""
    data = _fetch_report_data(db_path=db_path)
    stats = data["stats"]

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow(["FIMS - File Integrity Monitoring System Report"])
    writer.writerow(["Generated At", data["generated_at"]])
    writer.writerow([])

    writer.writerow(["SUMMARY METRICS"])
    writer.writerow(["Monitored Folders", stats["folder_count"]])
    writer.writerow(["Total Monitored Files", stats["total_files"]])
    writer.writerow(["Intact Files", stats["intact_files"]])
    writer.writerow(["Modified Files", stats["modified_files"]])
    writer.writerow(["New Files Detected", stats["new_files"]])
    writer.writerow(["Deleted Files", stats["deleted_files"]])
    writer.writerow(["Renamed/Moved Files", stats["renamed_files"]])
    writer.writerow(["Total Security Alerts", stats["total_alerts"]])
    writer.writerow(["Unreviewed Alerts", stats["unreviewed_alerts"]])
    writer.writerow([])

    writer.writerow(["MONITORED FOLDERS"])
    writer.writerow(["ID", "Name", "Path", "Files", "Status", "Baseline Created", "Last Scan"])
    for f in data["folders"]:
        writer.writerow([
            f["id"], f["name"], f["path"], f["file_count"],
            f["monitoring_status"], f["baseline_created_at"] or "N/A", f["last_scan_at"] or "Never",
        ])
    writer.writerow([])

    writer.writerow(["SECURITY ALERTS (LATEST 50)"])
    writer.writerow(["Alert ID", "Event Type", "Severity", "Status", "File Name", "File Path", "Previous SHA-256", "Current SHA-256", "Detected At"])
    for a in data["alerts"]:
        writer.writerow([
            a["id"], a["event_type"], a["severity"], a["status"],
            a["file_name"], a["file_path"], a["previous_hash"] or "", a["current_hash"] or "", a["detected_at"],
        ])
    writer.writerow([])

    writer.writerow(["RECENT ACTIVITY LOGS (LATEST 30)"])
    writer.writerow(["ID", "Action", "Category", "Message", "Timestamp"])
    for act in data["activities"]:
        writer.writerow([act["id"], act["action"], act["category"], act["message"], act["timestamp"]])

    log_activity("REPORT_CSV_EXPORTED", "Generated CSV integrity report", category="REPORT", db_path=db_path)
    return output.getvalue().encode("utf-8-sig")


def generate_pdf_report(db_path: Optional[str] = None) -> bytes:
    """Generate a formatted PDF security report using ReportLab."""
    data = _fetch_report_data(db_path=db_path)
    stats = data["stats"]

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=0.6 * inch,
        leftMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "FIMSTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0B1120"),
        spaceAfter=6,
    )
    subtitle_style = ParagraphStyle(
        "FIMSSubtitle",
        parent=styles["Normal"],
        fontSize=10,
        textColor=colors.HexColor("#475569"),
        spaceAfter=14,
    )
    section_style = ParagraphStyle(
        "FIMSSection",
        parent=styles["Heading2"],
        fontSize=13,
        textColor=colors.HexColor("#0F172A"),
        spaceBefore=12,
        spaceAfter=6,
    )
    cell_style = ParagraphStyle(
        "FIMSCell",
        parent=styles["Normal"],
        fontSize=8,
        leading=10,
    )

    elements: List[Any] = []
    elements.append(Paragraph("FIMS – File Integrity Monitoring System", title_style))
    elements.append(
        Paragraph(
            f"Security &amp; Integrity Audit Report &nbsp;|&nbsp; Generated: {data['generated_at']}",
            subtitle_style,
        )
    )

    # Summary Table
    elements.append(Paragraph("1. Executive Integrity Summary", section_style))
    summary_data = [
        ["Metric", "Value", "Metric", "Value"],
        ["Monitored Folders", str(stats["folder_count"]), "Total Monitored Files", str(stats["total_files"])],
        ["Intact Files", str(stats["intact_files"]), "Modified Files", str(stats["modified_files"])],
        ["New Files Detected", str(stats["new_files"]), "Deleted Files", str(stats["deleted_files"])],
        ["Renamed/Moved Files", str(stats["renamed_files"]), "Total Security Alerts", str(stats["total_alerts"])],
    ]
    summary_table = Table(summary_data, colWidths=[2.0 * inch, 1.4 * inch, 2.0 * inch, 1.4 * inch])
    summary_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0B1120")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#00D4FF")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ("PADDING", (0, 0), (-1, -1), 6),
        ])
    )
    elements.append(summary_table)

    # Monitored Folders
    elements.append(Paragraph("2. Monitored Folders", section_style))
    if data["folders"]:
        folder_rows = [["Name", "Path", "Files", "Status", "Last Scan"]]
        for f in data["folders"]:
            folder_rows.append([
                Paragraph(f["name"], cell_style),
                Paragraph(f["path"], cell_style),
                str(f["file_count"]),
                f["monitoring_status"],
                f["last_scan_at"] or "Never",
            ])
        ftable = Table(folder_rows, colWidths=[1.1 * inch, 2.8 * inch, 0.6 * inch, 0.9 * inch, 1.4 * inch])
        ftable.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#151F30")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("PADDING", (0, 0), (-1, -1), 5),
            ])
        )
        elements.append(ftable)
    else:
        elements.append(Paragraph("No monitored folders registered.", styles["Normal"]))

    # Security Alerts
    elements.append(Paragraph("3. Security Alert Summary (Latest 25)", section_style))
    if data["alerts"]:
        alert_rows = [["ID", "Event", "Severity", "File", "Status", "Detected At"]]
        for a in data["alerts"][:25]:
            alert_rows.append([
                str(a["id"]),
                a["event_type"],
                a["severity"],
                Paragraph(a["file_name"], cell_style),
                a["status"],
                a["detected_at"],
            ])
        atable = Table(alert_rows, colWidths=[0.45 * inch, 0.9 * inch, 0.85 * inch, 2.2 * inch, 1.0 * inch, 1.4 * inch])
        atable.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#151F30")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ("PADDING", (0, 0), (-1, -1), 5),
            ])
        )
        elements.append(atable)
    else:
        elements.append(Paragraph("No security alerts recorded.", styles["Normal"]))

    # Recent Activity
    elements.append(Paragraph("4. Recent Activity Log (Latest 15)", section_style))
    if data["activities"]:
        act_rows = [["Timestamp", "Action", "Message"]]
        for act in data["activities"][:15]:
            act_rows.append([
                act["timestamp"],
                act["action"],
                Paragraph(act["message"], cell_style),
            ])
        act_table = Table(act_rows, colWidths=[1.45 * inch, 1.55 * inch, 3.8 * inch])
        act_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#151F30")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ])
        )
        elements.append(act_table)

    elements.append(Spacer(1, 12))
    elements.append(
        Paragraph(
            "<i>Security Note: FIMS demonstrates SHA-256 cryptographic integrity verification. "
            "If an attacker can modify both monitored files and the local SQLite baseline database, "
            "integrity verification may be compromised.</i>",
            cell_style,
        )
    )

    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()
    log_activity("REPORT_PDF_EXPORTED", "Generated PDF integrity report", category="REPORT", db_path=db_path)
    return pdf_bytes
