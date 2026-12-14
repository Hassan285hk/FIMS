"""High-level scanning, dashboard aggregation, and safe Demo Mode helpers for FIMS."""

import os
from typing import Any, Dict, List, Optional

import config
from core.integrity_monitor import (
    add_monitored_folder,
    create_baseline,
    scan_all_folders,
    scan_folder,
)
from database.database import get_connection, local_now_str, log_activity

DEMO_SAMPLE_FILES = {
    "confidential.txt": (
        "CLASSIFICATION: CONFIDENTIAL\n"
        "Document ID: SEC-2026-001\n"
        "Access Policy: Authorized Personnel Only\n"
        "Checksum Verification: Enabled via FIMS SHA-256\n"
    ),
    "employee_records.txt": (
        "EMPLOYEE DIRECTORY SNAPSHOT\n"
        "1001 | Alice Johnson | Security Analyst | Active\n"
        "1002 | Bob Martinez  | Network Engineer | Active\n"
        "1003 | Carol Chen    | SOC Lead         | Active\n"
    ),
    "financial_report.txt": (
        "QUARTERLY FINANCIAL SUMMARY\n"
        "Quarter: Q4-2026\n"
        "Operating Budget: $420,000\n"
        "Security Allocation: $85,000\n"
        "Audit Status: Verified\n"
    ),
    "system_config.txt": (
        "# FIMS Protected System Configuration\n"
        "firewall_mode=strict\n"
        "ssh_root_login=disabled\n"
        "audit_logging=enabled\n"
        "hash_algorithm=SHA-256\n"
    ),
}


def get_dashboard_stats(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Compute live dashboard statistics from SQLite without hardcoded values."""
    with get_connection(db_path) as conn:
        status_rows = conn.execute(
            """
            SELECT integrity_status, COUNT(*) AS cnt
            FROM file_baselines
            GROUP BY integrity_status
            """
        ).fetchall()
        counts = {row["integrity_status"]: row["cnt"] for row in status_rows}

        total_files = sum(counts.values())
        intact_files = counts.get("INTACT", 0)
        modified_files = counts.get("MODIFIED", 0)
        new_files = counts.get("NEW", 0)
        deleted_files = counts.get("DELETED", 0)
        renamed_files = counts.get("RENAMED", 0)
        error_files = counts.get("ERROR", 0)

        alert_counts_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_alerts,
                SUM(CASE WHEN status = 'UNREVIEWED' THEN 1 ELSE 0 END) AS unreviewed_alerts,
                SUM(CASE WHEN severity = 'CRITICAL' AND status = 'UNREVIEWED' THEN 1 ELSE 0 END) AS critical_alerts
            FROM security_events
            """
        ).fetchone()

        folder_row = conn.execute(
            """
            SELECT COUNT(*) AS folder_count, MAX(last_scan_at) AS last_scan_at
            FROM monitored_folders
            """
        ).fetchone()

        recent_events = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, event_type, file_name, file_path, severity, status, detected_at, details
                FROM security_events
                ORDER BY id DESC
                LIMIT 8
                """
            ).fetchall()
        ]

        recent_activity = [
            dict(r)
            for r in conn.execute(
                """
                SELECT id, action, category, message, timestamp
                FROM activity_logs
                ORDER BY id DESC
                LIMIT 10
                """
            ).fetchall()
        ]

    return {
        "total_files": total_files,
        "intact_files": intact_files,
        "modified_files": modified_files,
        "new_files": new_files,
        "deleted_files": deleted_files,
        "renamed_files": renamed_files,
        "error_files": error_files,
        "total_alerts": alert_counts_row["total_alerts"] or 0,
        "unreviewed_alerts": alert_counts_row["unreviewed_alerts"] or 0,
        "critical_alerts": alert_counts_row["critical_alerts"] or 0,
        "folder_count": folder_row["folder_count"] or 0,
        "last_scan_at": folder_row["last_scan_at"] or "Never",
        "recent_events": recent_events,
        "recent_activity": recent_activity,
    }


def _get_or_register_demo_folder(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Ensure the dedicated demo_files directory exists and is registered."""
    demo_dir = os.path.realpath(config.DEMO_DIR)
    os.makedirs(demo_dir, exist_ok=True)

    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM monitored_folders WHERE LOWER(path) = LOWER(?)",
            (demo_dir,),
        ).fetchone()
        if row:
            return dict(row)

    return add_monitored_folder(demo_dir, db_path=db_path)


def setup_demo_files(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Create the 4 sample files inside the isolated demo_files directory and register it."""
    demo_dir = os.path.realpath(config.DEMO_DIR)
    os.makedirs(demo_dir, exist_ok=True)

    created: List[str] = []
    for fname, content in DEMO_SAMPLE_FILES.items():
        fpath = os.path.join(demo_dir, fname)
        with open(fpath, "w", encoding="utf-8") as fh:
            fh.write(content)
        created.append(fname)

    folder = _get_or_register_demo_folder(db_path=db_path)
    log_activity(
        action="DEMO_FILES_CREATED",
        category="DEMO",
        message=f"Created {len(created)} sample files in demo directory",
        details=demo_dir,
        db_path=db_path,
    )
    return {"folder_id": folder["id"], "demo_dir": demo_dir, "files": created}


def demo_create_baseline(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Create or reset baseline for the dedicated demo directory."""
    folder = _get_or_register_demo_folder(db_path=db_path)
    return create_baseline(folder["id"], force_reset=True, db_path=db_path)


def demo_modify_file(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Safely append a simulated unauthorized modification to system_config.txt in demo_files."""
    demo_dir = os.path.realpath(config.DEMO_DIR)
    target = os.path.join(demo_dir, "system_config.txt")
    if not os.path.exists(target):
        setup_demo_files(db_path=db_path)

    with open(target, "a", encoding="utf-8") as fh:
        fh.write(f"\n# UNAUTHORIZED_CHANGE_AT={local_now_str()}\nssh_root_login=enabled\n")

    log_activity(
        action="DEMO_FILE_MODIFIED",
        category="DEMO",
        message="Simulated unauthorized modification to demo_files/system_config.txt",
        db_path=db_path,
    )
    return {"modified_file": target}


def demo_create_new_file(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Safely create a suspicious new file inside demo_files."""
    demo_dir = os.path.realpath(config.DEMO_DIR)
    os.makedirs(demo_dir, exist_ok=True)
    target = os.path.join(demo_dir, "unauthorized_payload.txt")
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(f"Simulated rogue file dropped at {local_now_str()}\n")

    log_activity(
        action="DEMO_NEW_FILE",
        category="DEMO",
        message="Created simulated new file demo_files/unauthorized_payload.txt",
        db_path=db_path,
    )
    return {"new_file": target}


def demo_delete_file(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Safely delete confidential.txt inside demo_files only."""
    demo_dir = os.path.realpath(config.DEMO_DIR)
    target = os.path.join(demo_dir, "confidential.txt")
    if os.path.exists(target):
        os.remove(target)
        msg = "Deleted demo_files/confidential.txt to simulate tampering"
    else:
        msg = "demo_files/confidential.txt was already absent"

    log_activity(
        action="DEMO_FILE_DELETED",
        category="DEMO",
        message=msg,
        db_path=db_path,
    )
    return {"deleted_file": target}


def demo_run_scan(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Run an integrity scan on the demo folder."""
    folder = _get_or_register_demo_folder(db_path=db_path)
    return scan_folder(folder["id"], trigger="demo_scan", db_path=db_path)


def demo_reset(db_path: Optional[str] = None) -> Dict[str, Any]:
    """Reset demo directory files, remove extra demo files, and recreate clean baseline."""
    demo_dir = os.path.realpath(config.DEMO_DIR)
    os.makedirs(demo_dir, exist_ok=True)

    # Remove only files inside demo_files
    for fname in os.listdir(demo_dir):
        fpath = os.path.join(demo_dir, fname)
        if os.path.isfile(fpath) and not os.path.islink(fpath):
            os.remove(fpath)

    setup_demo_files(db_path=db_path)
    res = demo_create_baseline(db_path=db_path)

    with get_connection(db_path) as conn:
        conn.execute(
            "DELETE FROM security_events WHERE folder_id = ?",
            (res["folder_id"],),
        )

    log_activity(
        action="DEMO_RESET",
        category="DEMO",
        message="Reset demo environment, restored sample files, and rebuilt clean baseline",
        db_path=db_path,
    )
    return res
