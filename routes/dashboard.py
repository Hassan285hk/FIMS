"""Dashboard, Activity Logs, and Settings routes for FIMS."""

from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for

from core.file_watcher import monitoring_manager
from core.scanner import get_dashboard_stats
from database.database import get_all_settings, get_connection, log_activity, update_settings

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
def index():
    """Render the main SOC Overview dashboard."""
    stats = get_dashboard_stats()
    status = monitoring_manager.get_status()
    return render_template("dashboard.html", stats=stats, monitor_status=status, active_page="dashboard")


@dashboard_bp.route("/api/stats")
def api_stats():
    """Return live dashboard statistics and monitoring status as JSON."""
    return jsonify({
        "stats": get_dashboard_stats(),
        "monitor_status": monitoring_manager.get_status(),
    })


@dashboard_bp.route("/activity")
def activity_logs():
    """Render filterable Activity Logs page."""
    category = request.args.get("category", "ALL").strip().upper()
    query = request.args.get("q", "").strip()

    sql = "SELECT * FROM activity_logs WHERE 1=1"
    params = []
    if category and category != "ALL":
        sql += " AND category = ?"
        params.append(category)
    if query:
        sql += " AND (action LIKE ? OR message LIKE ? OR COALESCE(details, '') LIKE ?)"
        like_q = f"%{query}%"
        params.extend([like_q, like_q, like_q])
    sql += " ORDER BY id DESC LIMIT 200"

    with get_connection() as conn:
        logs = [dict(r) for r in conn.execute(sql, params).fetchall()]

    return render_template(
        "activity.html",
        logs=logs,
        category=category,
        query=query,
        active_page="activity",
    )


@dashboard_bp.route("/settings", methods=["GET", "POST"])
def settings_page():
    """View and update FIMS application settings."""
    if request.method == "POST":
        try:
            scan_interval = max(3, min(3600, int(request.form.get("scan_interval_seconds", 10))))
            debounce = max(0.5, min(30.0, float(request.form.get("debounce_seconds", 1.5))))
            max_mb = max(1, min(2048, int(request.form.get("max_file_size_mb", 100))))
            watchdog_enabled = "true" if request.form.get("watchdog_enabled") == "on" else "false"
            ignore_hidden = "true" if request.form.get("ignore_hidden_files") == "on" else "false"
            auto_start = "true" if request.form.get("auto_monitor_on_start") == "on" else "false"

            update_settings({
                "scan_interval_seconds": str(scan_interval),
                "debounce_seconds": str(debounce),
                "max_file_size_mb": str(max_mb),
                "watchdog_enabled": watchdog_enabled,
                "ignore_hidden_files": ignore_hidden,
                "auto_monitor_on_start": auto_start,
            })
            log_activity("SETTINGS_UPDATED", "Updated application monitoring settings", category="SYSTEM")
            flash("Settings saved successfully.", "success")
        except ValueError:
            flash("Invalid numeric value provided in settings.", "danger")
        return redirect(url_for("dashboard.settings_page"))

    settings = get_all_settings()
    return render_template("settings.html", settings=settings, active_page="settings")
