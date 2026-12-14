"""SQLite database initialization and connection management for FIMS."""

import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, Optional

import config


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def local_now_str() -> str:
    """Return current local timestamp formatted for display and storage."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def get_db_path(db_path: Optional[str] = None) -> str:
    """Return the active SQLite database path."""
    return db_path or config.DATABASE_PATH


@contextmanager
def get_connection(db_path: Optional[str] = None) -> Iterator[sqlite3.Connection]:
    """Yield a configured SQLite connection with row factory and foreign keys."""
    path = get_db_path(db_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    conn = sqlite3.connect(path, timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


DEFAULT_SETTINGS: Dict[str, str] = {
    "scan_interval_seconds": str(config.DEFAULT_SCAN_INTERVAL),
    "debounce_seconds": str(config.DEFAULT_DEBOUNCE_SECONDS),
    "watchdog_enabled": "true",
    "ignore_hidden_files": "true",
    "max_file_size_mb": "100",
    "auto_monitor_on_start": "false",
}


def init_db(db_path: Optional[str] = None) -> None:
    """Create all required tables and seed default application settings."""
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS monitored_folders (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                path TEXT NOT NULL UNIQUE,
                is_active INTEGER NOT NULL DEFAULT 1,
                monitoring_status TEXT NOT NULL DEFAULT 'IDLE',
                file_count INTEGER NOT NULL DEFAULT 0,
                baseline_created_at TEXT,
                last_scan_at TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS file_baselines (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                folder_id INTEGER NOT NULL,
                file_path TEXT NOT NULL UNIQUE,
                file_name TEXT NOT NULL,
                sha256_hash TEXT,
                file_size INTEGER NOT NULL DEFAULT 0,
                last_modified TEXT,
                hash_generated_at TEXT,
                current_hash TEXT,
                current_size INTEGER DEFAULT 0,
                current_modified TEXT,
                integrity_status TEXT NOT NULL DEFAULT 'INTACT',
                last_verified_at TEXT,
                FOREIGN KEY (folder_id) REFERENCES monitored_folders(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                folder_id INTEGER,
                event_type TEXT NOT NULL,
                file_path TEXT NOT NULL,
                file_name TEXT NOT NULL,
                previous_hash TEXT,
                current_hash TEXT,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'UNREVIEWED',
                details TEXT,
                detected_at TEXT NOT NULL,
                reviewed_at TEXT,
                FOREIGN KEY (folder_id) REFERENCES monitored_folders(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS activity_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                action TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'SYSTEM',
                message TEXT NOT NULL,
                details TEXT,
                timestamp TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS application_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_baselines_folder ON file_baselines(folder_id);
            CREATE INDEX IF NOT EXISTS idx_baselines_status ON file_baselines(integrity_status);
            CREATE INDEX IF NOT EXISTS idx_events_severity ON security_events(severity);
            CREATE INDEX IF NOT EXISTS idx_events_status ON security_events(status);
            CREATE INDEX IF NOT EXISTS idx_events_detected ON security_events(detected_at);
            CREATE INDEX IF NOT EXISTS idx_activity_timestamp ON activity_logs(timestamp);
            """
        )

        now = local_now_str()
        for key, value in DEFAULT_SETTINGS.items():
            conn.execute(
                """
                INSERT OR IGNORE INTO application_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                """,
                (key, value, now),
            )


def log_activity(
    action: str,
    message: str,
    category: str = "SYSTEM",
    details: Optional[str] = None,
    db_path: Optional[str] = None,
) -> None:
    """Persist an activity log entry in SQLite."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO activity_logs (action, category, message, details, timestamp)
            VALUES (?, ?, ?, ?, ?)
            """,
            (action, category, message, details, local_now_str()),
        )


def get_setting(key: str, default: Optional[str] = None, db_path: Optional[str] = None) -> Optional[str]:
    """Retrieve a single application setting value."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT value FROM application_settings WHERE key = ?",
            (key,),
        ).fetchone()
        return row["value"] if row else default


def get_all_settings(db_path: Optional[str] = None) -> Dict[str, str]:
    """Return all application settings as a dictionary."""
    with get_connection(db_path) as conn:
        rows = conn.execute("SELECT key, value FROM application_settings ORDER BY key").fetchall()
        return {row["key"]: row["value"] for row in rows}


def update_settings(updates: Dict[str, Any], db_path: Optional[str] = None) -> None:
    """Update multiple application settings safely."""
    now = local_now_str()
    with get_connection(db_path) as conn:
        for key, value in updates.items():
            conn.execute(
                """
                INSERT INTO application_settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                (str(key), str(value), now),
            )
