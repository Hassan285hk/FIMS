"""Core file integrity baseline and change detection engine for FIMS."""

import os
from typing import Any, Dict, List, Optional, Tuple

import config
from core.hashing import FileHashResult, inspect_file
from database.database import get_connection, get_setting, local_now_str, log_activity


class PathValidationError(ValueError):
    """Raised when a user-supplied folder path fails security or existence checks."""


def _is_root_or_system_dir(resolved_path: str) -> bool:
    """Prevent monitoring an entire drive root or OS system directory."""
    norm = os.path.normcase(os.path.abspath(resolved_path))
    drive, tail = os.path.splitdrive(norm)
    if tail in ("\\", "/", ""):
        return True
    system_root = os.environ.get("SystemRoot", r"C:\Windows")
    if norm == os.path.normcase(os.path.abspath(system_root)):
        return True
    return False


def is_within_directory(base_dir: str, target_path: str) -> bool:
    """Return True if target_path resolves strictly inside base_dir (prevents traversal/symlink escape)."""
    try:
        base_real = os.path.realpath(base_dir)
        target_real = os.path.realpath(target_path)
        return os.path.commonpath([base_real, target_real]) == base_real
    except (ValueError, OSError):
        return False


def validate_folder_path(raw_path: str) -> str:
    """Validate and normalize a user-supplied directory path."""
    if not raw_path or not isinstance(raw_path, str):
        raise PathValidationError("Folder path cannot be empty.")

    cleaned = raw_path.strip().strip('"').strip("'")
    if "\x00" in cleaned:
        raise PathValidationError("Invalid characters in folder path.")

    abs_path = os.path.abspath(cleaned)
    if not os.path.exists(abs_path):
        raise PathValidationError(f"Folder does not exist: {abs_path}")
    if os.path.islink(abs_path):
        raise PathValidationError("Symbolic links cannot be registered as monitored folders.")
    if not os.path.isdir(abs_path):
        raise PathValidationError(f"Path is not a directory: {abs_path}")

    real_path = os.path.realpath(abs_path)
    if _is_root_or_system_dir(real_path):
        raise PathValidationError(
            "Monitoring an entire drive root or Windows system directory is not permitted."
        )

    try:
        os.listdir(real_path)
    except PermissionError as exc:
        raise PathValidationError(f"Permission denied accessing folder: {real_path}") from exc
    except OSError as exc:
        raise PathValidationError(f"Unable to read folder: {exc.strerror or str(exc)}") from exc

    return real_path


def _is_hidden_name(name: str) -> bool:
    return name.startswith(".")


def collect_eligible_files(folder_path: str, ignore_hidden: bool = True) -> List[str]:
    """Recursively collect eligible regular files inside folder_path without following symlinks."""
    eligible: List[str] = []
    base_real = os.path.realpath(folder_path)

    for root, dirs, files in os.walk(base_real, followlinks=False):
        # Filter out ignored, hidden, or symlinked directories in-place
        filtered_dirs = []
        for d in dirs:
            if d in config.IGNORED_DIRS:
                continue
            if ignore_hidden and _is_hidden_name(d):
                continue
            full_dir = os.path.join(root, d)
            if os.path.islink(full_dir) or not is_within_directory(base_real, full_dir):
                continue
            filtered_dirs.append(d)
        dirs[:] = sorted(filtered_dirs)

        for fname in sorted(files):
            if ignore_hidden and _is_hidden_name(fname):
                continue
            _, ext = os.path.splitext(fname)
            if ext.lower() in config.IGNORED_EXTENSIONS:
                continue
            full_path = os.path.join(root, fname)
            if os.path.islink(full_path) or not is_within_directory(base_real, full_path):
                continue
            eligible.append(os.path.abspath(full_path))

    return eligible


def _classify_severity(event_type: str, file_name: str) -> str:
    """Assign SOC severity level based on event type and file sensitivity."""
    lower_name = file_name.lower()
    _, ext = os.path.splitext(lower_name)
    is_high_priority = ext in config.HIGH_PRIORITY_EXTENSIONS or any(
        kw in lower_name for kw in config.HIGH_PRIORITY_KEYWORDS
    )

    if event_type == "DELETED":
        return "CRITICAL"
    if event_type == "MODIFIED":
        return "CRITICAL" if is_high_priority else "HIGH"
    if event_type in ("NEW", "RENAMED"):
        return "MEDIUM"
    return "INFO"


def _record_security_event(
    conn: Any,
    folder_id: int,
    event_type: str,
    file_path: str,
    file_name: str,
    previous_hash: Optional[str],
    current_hash: Optional[str],
    details: str,
) -> bool:
    """Insert a security event if an identical unreviewed event does not already exist."""
    existing = conn.execute(
        """
        SELECT id FROM security_events
        WHERE folder_id = ? AND event_type = ? AND file_path = ?
          AND COALESCE(previous_hash, '') = ? AND COALESCE(current_hash, '') = ?
          AND status = 'UNREVIEWED'
        LIMIT 1
        """,
        (folder_id, event_type, file_path, previous_hash or "", current_hash or ""),
    ).fetchone()

    if existing:
        return False

    severity = _classify_severity(event_type, file_name)
    conn.execute(
        """
        INSERT INTO security_events
            (folder_id, event_type, file_path, file_name, previous_hash, current_hash, severity, status, details, detected_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, 'UNREVIEWED', ?, ?)
        """,
        (
            folder_id,
            event_type,
            file_path,
            file_name,
            previous_hash,
            current_hash,
            severity,
            details,
            local_now_str(),
        ),
    )
    return True


def add_monitored_folder(raw_path: str, db_path: Optional[str] = None) -> Dict[str, Any]:
    """Validate and register a folder for monitoring."""
    valid_path = validate_folder_path(raw_path)
    folder_name = os.path.basename(valid_path) or valid_path
    now = local_now_str()

    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT id, path FROM monitored_folders WHERE LOWER(path) = LOWER(?)",
            (valid_path,),
        ).fetchone()
        if existing:
            raise PathValidationError(f"Folder is already registered: {valid_path}")

        cursor = conn.execute(
            """
            INSERT INTO monitored_folders (name, path, is_active, monitoring_status, file_count, created_at)
            VALUES (?, ?, 1, 'IDLE', 0, ?)
            """,
            (folder_name, valid_path, now),
        )
        folder_id = cursor.lastrowid

    log_activity(
        action="FOLDER_ADDED",
        category="MONITORING",
        message=f"Registered monitored folder: {folder_name}",
        details=valid_path,
        db_path=db_path,
    )
    return {"id": folder_id, "name": folder_name, "path": valid_path}


def remove_monitored_folder(folder_id: int, db_path: Optional[str] = None) -> bool:
    """Remove a monitored folder and its baseline records."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT id, name, path FROM monitored_folders WHERE id = ?",
            (folder_id,),
        ).fetchone()
        if not row:
            return False
        conn.execute("DELETE FROM monitored_folders WHERE id = ?", (folder_id,))

    log_activity(
        action="FOLDER_REMOVED",
        category="MONITORING",
        message=f"Removed monitored folder: {row['name']}",
        details=row["path"],
        db_path=db_path,
    )
    return True


def create_baseline(
    folder_id: int,
    force_reset: bool = False,
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Create or explicitly reset the trusted SHA-256 baseline for a monitored folder."""
    ignore_hidden = get_setting("ignore_hidden_files", "true", db_path=db_path) == "true"
    max_mb = int(get_setting("max_file_size_mb", "100", db_path=db_path) or "100")
    max_bytes = max_mb * 1024 * 1024

    with get_connection(db_path) as conn:
        folder = conn.execute(
            "SELECT * FROM monitored_folders WHERE id = ?",
            (folder_id,),
        ).fetchone()
        if not folder:
            raise ValueError("Monitored folder not found.")

        if folder["baseline_created_at"] and not force_reset:
            raise RuntimeError(
                "A trusted baseline already exists for this folder. Confirm baseline reset to overwrite it."
            )

        folder_path = validate_folder_path(folder["path"])
        files = collect_eligible_files(folder_path, ignore_hidden=ignore_hidden)

        conn.execute("DELETE FROM file_baselines WHERE folder_id = ?", (folder_id,))

        indexed_count = 0
        error_count = 0
        now = local_now_str()

        for fpath in files:
            result: FileHashResult = inspect_file(fpath, max_size_bytes=max_bytes)
            if result.ok:
                status = "INTACT"
                indexed_count += 1
            else:
                status = "ERROR"
                error_count += 1

            conn.execute(
                """
                INSERT INTO file_baselines (
                    folder_id, file_path, file_name, sha256_hash, file_size,
                    last_modified, hash_generated_at, current_hash, current_size,
                    current_modified, integrity_status, last_verified_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    folder_id,
                    result.file_path,
                    result.file_name,
                    result.sha256_hash,
                    result.file_size,
                    result.last_modified,
                    result.hash_generated_at,
                    result.sha256_hash,
                    result.file_size,
                    result.last_modified,
                    status,
                    now,
                ),
            )

        conn.execute(
            """
            UPDATE monitored_folders
            SET file_count = ?, baseline_created_at = ?, last_scan_at = ?
            WHERE id = ?
            """,
            (indexed_count, now, now, folder_id),
        )

    action = "BASELINE_RESET" if force_reset else "BASELINE_CREATED"
    log_activity(
        action=action,
        category="BASELINE",
        message=f"{'Reset' if force_reset else 'Created'} SHA-256 baseline for {folder['name']} ({indexed_count} files indexed)",
        details=f"Path: {folder['path']} | Errors: {error_count}",
        db_path=db_path,
    )

    return {
        "folder_id": folder_id,
        "folder_name": folder["name"],
        "indexed_files": indexed_count,
        "errors": error_count,
        "baseline_created_at": now,
    }


def scan_folder(
    folder_id: int,
    trigger: str = "manual",
    db_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify current folder state against the trusted baseline without modifying the baseline."""
    ignore_hidden = get_setting("ignore_hidden_files", "true", db_path=db_path) == "true"
    max_mb = int(get_setting("max_file_size_mb", "100", db_path=db_path) or "100")
    max_bytes = max_mb * 1024 * 1024

    with get_connection(db_path) as conn:
        folder = conn.execute(
            "SELECT * FROM monitored_folders WHERE id = ?",
            (folder_id,),
        ).fetchone()
        if not folder:
            raise ValueError("Monitored folder not found.")
        if not folder["baseline_created_at"]:
            raise RuntimeError(
                f"No baseline exists for '{folder['name']}'. Create a baseline before scanning."
            )

        folder_path = validate_folder_path(folder["path"])
        now = local_now_str()

        baseline_rows = conn.execute(
            "SELECT * FROM file_baselines WHERE folder_id = ?",
            (folder_id,),
        ).fetchall()
        baseline_map: Dict[str, Any] = {row["file_path"]: row for row in baseline_rows}

        disk_files = collect_eligible_files(folder_path, ignore_hidden=ignore_hidden)
        disk_set = set(disk_files)

        # Inspect all files currently on disk
        disk_results: Dict[str, FileHashResult] = {
            fpath: inspect_file(fpath, max_size_bytes=max_bytes) for fpath in disk_files
        }

        # Identify candidate deleted (trusted baseline missing from disk) and new (on disk, not in trusted baseline)
        missing_trusted_paths: List[str] = [
            path
            for path, row in baseline_map.items()
            if row["sha256_hash"] is not None and path not in disk_set
        ]
        new_disk_paths: List[str] = [
            path
            for path in disk_files
            if path not in baseline_map or baseline_map[path]["sha256_hash"] is None
        ]

        # Correlate unique 1-to-1 hash matches as likely RENAMED/MOVED
        deleted_by_hash: Dict[str, List[str]] = {}
        for mpath in missing_trusted_paths:
            h = baseline_map[mpath]["sha256_hash"]
            if h:
                deleted_by_hash.setdefault(h, []).append(mpath)

        new_by_hash: Dict[str, List[str]] = {}
        for npath in new_disk_paths:
            res = disk_results[npath]
            if res.ok and res.sha256_hash:
                new_by_hash.setdefault(res.sha256_hash, []).append(npath)

        renamed_pairs: List[Tuple[str, str, str]] = []  # (old_path, new_path, hash)
        matched_old = set()
        matched_new = set()
        for h, old_list in deleted_by_hash.items():
            new_list = new_by_hash.get(h, [])
            if len(old_list) == 1 and len(new_list) == 1:
                old_p, new_p = old_list[0], new_list[0]
                renamed_pairs.append((old_p, new_p, h))
                matched_old.add(old_p)
                matched_new.add(new_p)

        summary = {
            "folder_id": folder_id,
            "folder_name": folder["name"],
            "intact": 0,
            "modified": 0,
            "new": 0,
            "deleted": 0,
            "renamed": 0,
            "errors": 0,
            "alerts_created": 0,
            "scanned_at": now,
        }

        # 1. Process renamed/moved files
        for old_p, new_p, h in renamed_pairs:
            res = disk_results[new_p]
            conn.execute(
                """
                UPDATE file_baselines
                SET integrity_status = 'RENAMED', current_hash = ?, current_size = ?,
                    current_modified = ?, last_verified_at = ?
                WHERE file_path = ?
                """,
                (h, res.file_size, res.last_modified, now, old_p),
            )
            if new_p in baseline_map:
                conn.execute(
                    """
                    UPDATE file_baselines
                    SET current_hash = ?, current_size = ?, current_modified = ?,
                        integrity_status = 'RENAMED', last_verified_at = ?
                    WHERE file_path = ?
                    """,
                    (h, res.file_size, res.last_modified, now, new_p),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO file_baselines (
                        folder_id, file_path, file_name, sha256_hash, file_size,
                        last_modified, hash_generated_at, current_hash, current_size,
                        current_modified, integrity_status, last_verified_at
                    )
                    VALUES (?, ?, ?, NULL, 0, NULL, NULL, ?, ?, ?, 'RENAMED', ?)
                    """,
                    (folder_id, new_p, res.file_name, h, res.file_size, res.last_modified, now),
                )
            created = _record_security_event(
                conn,
                folder_id,
                "RENAMED",
                new_p,
                res.file_name,
                h,
                h,
                f"Likely renamed/moved from {old_p} to {new_p} (exact SHA-256 match)",
            )
            summary["renamed"] += 1
            if created:
                summary["alerts_created"] += 1

        # 2. Process existing baseline files still on disk
        for path, row in baseline_map.items():
            if row["sha256_hash"] is None:
                continue  # handled under new files
            if path not in disk_set:
                if path in matched_old:
                    continue
                conn.execute(
                    """
                    UPDATE file_baselines
                    SET integrity_status = 'DELETED', current_hash = NULL,
                        current_size = 0, last_verified_at = ?
                    WHERE id = ?
                    """,
                    (now, row["id"]),
                )
                created = _record_security_event(
                    conn,
                    folder_id,
                    "DELETED",
                    path,
                    row["file_name"],
                    row["sha256_hash"],
                    None,
                    f"Baseline file missing from monitored directory: {path}",
                )
                summary["deleted"] += 1
                if created:
                    summary["alerts_created"] += 1
                continue

            res = disk_results[path]
            if not res.ok:
                conn.execute(
                    """
                    UPDATE file_baselines
                    SET integrity_status = 'ERROR', last_verified_at = ?
                    WHERE id = ?
                    """,
                    (now, row["id"]),
                )
                created = _record_security_event(
                    conn,
                    folder_id,
                    "ERROR",
                    path,
                    row["file_name"],
                    row["sha256_hash"],
                    None,
                    res.error or "Error reading file during integrity scan",
                )
                summary["errors"] += 1
                if created:
                    summary["alerts_created"] += 1
            elif res.sha256_hash == row["sha256_hash"]:
                conn.execute(
                    """
                    UPDATE file_baselines
                    SET current_hash = ?, current_size = ?, current_modified = ?,
                        integrity_status = 'INTACT', last_verified_at = ?
                    WHERE id = ?
                    """,
                    (res.sha256_hash, res.file_size, res.last_modified, now, row["id"]),
                )
                summary["intact"] += 1
            else:
                conn.execute(
                    """
                    UPDATE file_baselines
                    SET current_hash = ?, current_size = ?, current_modified = ?,
                        integrity_status = 'MODIFIED', last_verified_at = ?
                    WHERE id = ?
                    """,
                    (res.sha256_hash, res.file_size, res.last_modified, now, row["id"]),
                )
                created = _record_security_event(
                    conn,
                    folder_id,
                    "MODIFIED",
                    path,
                    row["file_name"],
                    row["sha256_hash"],
                    res.sha256_hash,
                    f"SHA-256 mismatch detected! Baseline hash differs from current file hash.",
                )
                summary["modified"] += 1
                if created:
                    summary["alerts_created"] += 1

        # 3. Process newly discovered files (not in trusted baseline)
        for path in new_disk_paths:
            if path in matched_new:
                continue
            res = disk_results[path]
            status = "NEW" if res.ok else "ERROR"
            if path in baseline_map:
                conn.execute(
                    """
                    UPDATE file_baselines
                    SET current_hash = ?, current_size = ?, current_modified = ?,
                        integrity_status = ?, last_verified_at = ?
                    WHERE file_path = ?
                    """,
                    (res.sha256_hash, res.file_size, res.last_modified, status, now, path),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO file_baselines (
                        folder_id, file_path, file_name, sha256_hash, file_size,
                        last_modified, hash_generated_at, current_hash, current_size,
                        current_modified, integrity_status, last_verified_at
                    )
                    VALUES (?, ?, ?, NULL, 0, NULL, NULL, ?, ?, ?, ?, ?)
                    """,
                    (folder_id, path, res.file_name, res.sha256_hash, res.file_size, res.last_modified, status, now),
                )
            if res.ok:
                created = _record_security_event(
                    conn,
                    folder_id,
                    "NEW",
                    path,
                    res.file_name,
                    None,
                    res.sha256_hash,
                    f"New unbaselined file detected: {path}",
                )
                summary["new"] += 1
                if created:
                    summary["alerts_created"] += 1
            else:
                summary["errors"] += 1

        # Remove stale unbaselined 'NEW' entries if those unbaselined files were later deleted from disk
        for path, row in baseline_map.items():
            if row["sha256_hash"] is None and path not in disk_set:
                conn.execute("DELETE FROM file_baselines WHERE id = ?", (row["id"],))

        conn.execute(
            "UPDATE monitored_folders SET last_scan_at = ?, file_count = ? WHERE id = ?",
            (now, len(disk_files), folder_id),
        )

    log_activity(
        action="SCAN_COMPLETED",
        category="SCAN",
        message=(
            f"Scan ({trigger}) for {folder['name']}: "
            f"{summary['intact']} intact, {summary['modified']} modified, "
            f"{summary['new']} new, {summary['deleted']} deleted, {summary['renamed']} renamed"
        ),
        details=f"Alerts created: {summary['alerts_created']}",
        db_path=db_path,
    )
    return summary


def scan_all_folders(trigger: str = "manual", db_path: Optional[str] = None) -> List[Dict[str, Any]]:
    """Scan all active monitored folders that have a baseline."""
    with get_connection(db_path) as conn:
        folders = conn.execute(
            "SELECT id, name FROM monitored_folders WHERE is_active = 1 AND baseline_created_at IS NOT NULL"
        ).fetchall()

    results = []
    for folder in folders:
        try:
            results.append(scan_folder(folder["id"], trigger=trigger, db_path=db_path))
        except Exception as exc:
            log_activity(
                action="SCAN_ERROR",
                category="ERROR",
                message=f"Scan failed for {folder['name']}: {exc}",
                db_path=db_path,
            )
    return results
