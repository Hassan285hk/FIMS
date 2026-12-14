"""Security Alerts routes for FIMS."""

import csv
import io

from flask import Blueprint, Response, flash, redirect, render_template, request, url_for

from database.database import get_connection, local_now_str, log_activity

alerts_bp = Blueprint("alerts", __name__)


@alerts_bp.route("/alerts")
def alerts_page():
    """Render filterable Security Alerts page."""
    severity = request.args.get("severity", "ALL").strip().upper()
    event_type = request.args.get("event_type", "ALL").strip().upper()
    status = request.args.get("status", "ALL").strip().upper()
    query = request.args.get("q", "").strip()

    sql = "SELECT * FROM security_events WHERE 1=1"
    params = []
    if severity != "ALL":
        sql += " AND severity = ?"
        params.append(severity)
    if event_type != "ALL":
        sql += " AND event_type = ?"
        params.append(event_type)
    if status != "ALL":
        sql += " AND status = ?"
        params.append(status)
    if query:
        sql += " AND (file_name LIKE ? OR file_path LIKE ? OR COALESCE(details, '') LIKE ?)"
        like_q = f"%{query}%"
        params.extend([like_q, like_q, like_q])
    sql += " ORDER BY id DESC LIMIT 300"

    with get_connection() as conn:
        alerts = [dict(r) for r in conn.execute(sql, params).fetchall()]

    return render_template(
        "alerts.html",
        alerts=alerts,
        severity=severity,
        event_type=event_type,
        status=status,
        query=query,
        active_page="alerts",
    )


@alerts_bp.route("/alerts/<int:alert_id>/review", methods=["POST"])
def mark_reviewed(alert_id: int):
    """Mark a single security alert as REVIEWED."""
    now = local_now_str()
    with get_connection() as conn:
        conn.execute(
            "UPDATE security_events SET status = 'REVIEWED', reviewed_at = ? WHERE id = ?",
            (now, alert_id),
        )
    log_activity("ALERT_REVIEWED", f"Marked security alert #{alert_id} as REVIEWED", category="ALERT")
    flash(f"Alert #{alert_id} marked as reviewed.", "success")
    return redirect(request.referrer or url_for("alerts.alerts_page"))


@alerts_bp.route("/alerts/review-all", methods=["POST"])
def mark_all_reviewed():
    """Mark all unreviewed security alerts as REVIEWED."""
    now = local_now_str()
    with get_connection() as conn:
        cur = conn.execute(
            "UPDATE security_events SET status = 'REVIEWED', reviewed_at = ? WHERE status = 'UNREVIEWED'",
            (now,),
        )
        count = cur.rowcount
    log_activity("ALERTS_BULK_REVIEWED", f"Marked {count} alert(s) as REVIEWED", category="ALERT")
    flash(f"Marked {count} unreviewed alert(s) as reviewed.", "success")
    return redirect(url_for("alerts.alerts_page"))


@alerts_bp.route("/alerts/export")
def export_alerts_csv():
    """Export all recorded security alerts as CSV."""
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM security_events ORDER BY id DESC").fetchall()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Alert ID", "Event Type", "Severity", "Status", "File Name", "File Path", "Previous SHA-256", "Current SHA-256", "Details", "Detected At", "Reviewed At"])
    for r in rows:
        writer.writerow([
            r["id"], r["event_type"], r["severity"], r["status"],
            r["file_name"], r["file_path"], r["previous_hash"] or "",
            r["current_hash"] or "", r["details"] or "", r["detected_at"], r["reviewed_at"] or "",
        ])

    return Response(
        output.getvalue().encode("utf-8-sig"),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=fims_security_alerts.csv"},
    )
