"""File Integrity table and manual hash verification routes."""

from flask import Blueprint, flash, redirect, render_template, request, url_for

from core.hashing import inspect_file
from database.database import get_connection, local_now_str, log_activity

files_bp = Blueprint("files", __name__)


@files_bp.route("/integrity")
def integrity_page():
    """Display monitored files, SHA-256 hashes, and integrity statuses."""
    status_filter = request.args.get("status", "ALL").strip().upper()
    query = request.args.get("q", "").strip()

    sql = """
        SELECT fb.*, mf.name AS folder_name
        FROM file_baselines fb
        JOIN monitored_folders mf ON mf.id = fb.folder_id
        WHERE 1=1
    """
    params = []
    if status_filter and status_filter != "ALL":
        sql += " AND fb.integrity_status = ?"
        params.append(status_filter)
    if query:
        sql += " AND (fb.file_name LIKE ? OR fb.file_path LIKE ? OR COALESCE(fb.sha256_hash, '') LIKE ? OR COALESCE(fb.current_hash, '') LIKE ?)"
        like_q = f"%{query}%"
        params.extend([like_q, like_q, like_q, like_q])
    sql += " ORDER BY CASE fb.integrity_status WHEN 'MODIFIED' THEN 1 WHEN 'DELETED' THEN 2 WHEN 'NEW' THEN 3 WHEN 'RENAMED' THEN 4 WHEN 'ERROR' THEN 5 ELSE 6 END, fb.file_name ASC"

    with get_connection() as conn:
        files = [dict(r) for r in conn.execute(sql, params).fetchall()]

    return render_template(
        "integrity.html",
        files=files,
        status_filter=status_filter,
        query=query,
        active_page="integrity",
    )


@files_bp.route("/integrity/<int:file_id>/verify", methods=["POST"])
def verify_single_file(file_id: int):
    """Manually re-compute SHA-256 for a single file and compare with baseline."""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM file_baselines WHERE id = ?", (file_id,)).fetchone()
        if not row:
            flash("File record not found.", "warning")
            return redirect(url_for("files.integrity_page"))

        now = local_now_str()
        res = inspect_file(row["file_path"])
        if not res.ok:
            new_status = "DELETED" if "not found" in (res.error or "").lower() else "ERROR"
            conn.execute(
                "UPDATE file_baselines SET integrity_status = ?, current_hash = NULL, last_verified_at = ? WHERE id = ?",
                (new_status, now, file_id),
            )
            flash(f"Verification for '{row['file_name']}': {new_status} ({res.error}).", "danger")
        elif row["sha256_hash"] is None:
            conn.execute(
                "UPDATE file_baselines SET current_hash = ?, current_size = ?, current_modified = ?, integrity_status = 'NEW', last_verified_at = ? WHERE id = ?",
                (res.sha256_hash, res.file_size, res.last_modified, now, file_id),
            )
            flash(f"'{row['file_name']}' is unbaselined (NEW). Hash: {res.sha256_hash[:16]}...", "warning")
        elif res.sha256_hash == row["sha256_hash"]:
            conn.execute(
                "UPDATE file_baselines SET current_hash = ?, current_size = ?, current_modified = ?, integrity_status = 'INTACT', last_verified_at = ? WHERE id = ?",
                (res.sha256_hash, res.file_size, res.last_modified, now, file_id),
            )
            flash(f"'{row['file_name']}' verified INTACT. SHA-256 matches trusted baseline.", "success")
        else:
            conn.execute(
                "UPDATE file_baselines SET current_hash = ?, current_size = ?, current_modified = ?, integrity_status = 'MODIFIED', last_verified_at = ? WHERE id = ?",
                (res.sha256_hash, res.file_size, res.last_modified, now, file_id),
            )
            flash(f"INTEGRITY MISMATCH on '{row['file_name']}'! Current SHA-256 differs from baseline.", "danger")

    log_activity("MANUAL_FILE_VERIFY", f"Manually verified SHA-256 for {row['file_name']}", category="SCAN")
    return redirect(url_for("files.integrity_page"))
