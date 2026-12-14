"""Folder monitoring, baseline management, and Demo Mode routes."""

from flask import Blueprint, flash, jsonify, redirect, render_template, request, url_for

from core.file_watcher import monitoring_manager
from core.integrity_monitor import (
    PathValidationError,
    add_monitored_folder,
    create_baseline,
    remove_monitored_folder,
    scan_all_folders,
    scan_folder,
)
from core.scanner import (
    demo_create_baseline,
    demo_create_new_file,
    demo_delete_file,
    demo_modify_file,
    demo_reset,
    demo_run_scan,
    setup_demo_files,
)
from database.database import get_connection

monitoring_bp = Blueprint("monitoring", __name__)


@monitoring_bp.route("/monitoring")
def monitoring_page():
    """Render Folder Monitoring and Demo Mode control panel."""
    with get_connection() as conn:
        folders = [
            dict(r)
            for r in conn.execute(
                """
                SELECT mf.*,
                    (SELECT COUNT(*) FROM file_baselines fb WHERE fb.folder_id = mf.id AND fb.integrity_status = 'INTACT') AS intact_count,
                    (SELECT COUNT(*) FROM file_baselines fb WHERE fb.folder_id = mf.id AND fb.integrity_status != 'INTACT') AS changed_count
                FROM monitored_folders mf
                ORDER BY mf.id DESC
                """
            ).fetchall()
        ]
    return render_template(
        "monitoring.html",
        folders=folders,
        monitor_status=monitoring_manager.get_status(),
        active_page="monitoring",
    )


@monitoring_bp.route("/monitoring/add", methods=["POST"])
def add_folder():
    """Validate and add a folder to FIMS monitoring."""
    raw_path = request.form.get("folder_path", "")
    try:
        folder = add_monitored_folder(raw_path)
        monitoring_manager.refresh_watches()
        flash(f"Folder '{folder['name']}' registered. Click 'Create Baseline' to establish its trusted reference state.", "success")
    except PathValidationError as exc:
        flash(str(exc), "danger")
    except Exception:
        flash("Unable to register folder due to an unexpected error.", "danger")
    return redirect(url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/monitoring/<int:folder_id>/baseline", methods=["POST"])
def build_baseline(folder_id: int):
    """Create or explicitly reset the SHA-256 baseline for a folder."""
    force_reset = request.form.get("confirm_reset") == "true"
    try:
        res = create_baseline(folder_id, force_reset=force_reset)
        flash(
            f"Trusted SHA-256 baseline {'reset' if force_reset else 'created'} for '{res['folder_name']}': "
            f"{res['indexed_files']} file(s) indexed.",
            "success",
        )
    except RuntimeError as exc:
        flash(str(exc), "warning")
    except Exception as exc:
        flash(f"Baseline operation failed: {exc}", "danger")
    return redirect(url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/monitoring/<int:folder_id>/scan", methods=["POST"])
def scan_single_folder(folder_id: int):
    """Run an integrity verification scan on a single folder."""
    try:
        res = scan_folder(folder_id, trigger="manual")
        flash(
            f"Scan complete for '{res['folder_name']}': {res['intact']} intact, "
            f"{res['modified']} modified, {res['new']} new, {res['deleted']} deleted, {res['renamed']} renamed.",
            "info" if res["alerts_created"] == 0 else "warning",
        )
    except RuntimeError as exc:
        flash(str(exc), "warning")
    except Exception as exc:
        flash(f"Scan failed: {exc}", "danger")
    return redirect(url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/monitoring/<int:folder_id>/remove", methods=["POST"])
def delete_folder(folder_id: int):
    """Remove a monitored folder."""
    if remove_monitored_folder(folder_id):
        monitoring_manager.refresh_watches()
        flash("Monitored folder removed.", "info")
    else:
        flash("Folder not found.", "warning")
    return redirect(url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/monitoring/start", methods=["POST"])
def start_monitoring():
    """Start automatic watchdog/periodic monitoring."""
    status = monitoring_manager.start()
    flash(f"Monitoring started ({status['mode']}).", "success")
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/monitoring/stop", methods=["POST"])
def stop_monitoring():
    """Stop automatic monitoring."""
    monitoring_manager.stop()
    flash("Automatic monitoring stopped.", "info")
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/monitoring/scan-all", methods=["POST"])
def quick_scan_all():
    """Run an immediate integrity scan across all baselined folders."""
    results = scan_all_folders(trigger="quick_scan")
    if not results:
        flash("No baselined folders found to scan. Add a folder and create a baseline first.", "warning")
    else:
        total_changes = sum(r["modified"] + r["new"] + r["deleted"] + r["renamed"] for r in results)
        flash(
            f"Quick scan completed across {len(results)} folder(s). Total integrity changes detected: {total_changes}.",
            "success" if total_changes == 0 else "warning",
        )
    return redirect(request.referrer or url_for("dashboard.index"))


@monitoring_bp.route("/api/browse-folder")
def browse_folder():
    """Open a native Windows folder selection dialog if tkinter is available."""
    try:
        import tkinter as tk
        from tkinter import filedialog

        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        selected = filedialog.askdirectory(title="Select Folder to Monitor in FIMS")
        root.destroy()
        return jsonify({"ok": True, "path": selected or ""})
    except Exception as exc:
        return jsonify({"ok": False, "error": f"Folder dialog unavailable: {exc}"})


# --- Safe Demonstration Mode Endpoints ---

@monitoring_bp.route("/demo/create-files", methods=["POST"])
def demo_step_create_files():
    res = setup_demo_files()
    monitoring_manager.refresh_watches()
    flash(f"Demo files created in '{res['demo_dir']}': {', '.join(res['files'])}.", "success")
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/demo/create-baseline", methods=["POST"])
def demo_step_baseline():
    res = demo_create_baseline()
    flash(f"Demo baseline created: {res['indexed_files']} sample files indexed with SHA-256.", "success")
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/demo/modify-file", methods=["POST"])
def demo_step_modify():
    demo_modify_file()
    flash("Simulated unauthorized modification applied to demo_files/system_config.txt. Run Integrity Scan to detect!", "warning")
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/demo/new-file", methods=["POST"])
def demo_step_new_file():
    demo_create_new_file()
    flash("Created simulated rogue file demo_files/unauthorized_payload.txt. Run Integrity Scan to detect!", "warning")
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/demo/delete-file", methods=["POST"])
def demo_step_delete():
    demo_delete_file()
    flash("Deleted demo_files/confidential.txt. Run Integrity Scan to detect!", "danger")
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/demo/scan", methods=["POST"])
def demo_step_scan():
    res = demo_run_scan()
    flash(
        f"Demo Scan Results: {res['intact']} Intact, {res['modified']} Modified, "
        f"{res['new']} New, {res['deleted']} Deleted. Alerts created: {res['alerts_created']}.",
        "info" if res["alerts_created"] == 0 else "warning",
    )
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))


@monitoring_bp.route("/demo/reset", methods=["POST"])
def demo_step_reset():
    res = demo_reset()
    flash(f"Demo environment reset cleanly ({res['indexed_files']} files restored to INTACT baseline).", "success")
    return redirect(request.referrer or url_for("monitoring.monitoring_page"))
