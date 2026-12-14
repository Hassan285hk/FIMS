"""Automatic filesystem monitoring using watchdog with debouncing and periodic fallback."""

import os
import threading
import time
from typing import Any, Dict, Optional

try:
    from watchdog.events import FileSystemEvent, FileSystemEventHandler
    from watchdog.observers import Observer

    WATCHDOG_AVAILABLE = True
except ImportError:  # pragma: no cover
    WATCHDOG_AVAILABLE = False
    Observer = None  # type: ignore
    FileSystemEvent = Any  # type: ignore
    FileSystemEventHandler = object  # type: ignore

import config
from core.integrity_monitor import scan_all_folders, scan_folder
from database.database import get_connection, get_setting, log_activity


class _DebouncedFolderHandler(FileSystemEventHandler):
    """Watchdog event handler that coalesces rapid OS events per folder."""

    def __init__(self, manager: "MonitoringManager", folder_id: int, folder_path: str) -> None:
        super().__init__()
        self.manager = manager
        self.folder_id = folder_id
        self.folder_path = os.path.realpath(folder_path)

    def _should_ignore(self, event: FileSystemEvent) -> bool:
        if getattr(event, "is_directory", False):
            return False
        src = getattr(event, "src_path", "") or ""
        name = os.path.basename(src)
        _, ext = os.path.splitext(name)
        if ext.lower() in config.IGNORED_EXTENSIONS:
            return True
        for part in src.split(os.sep):
            if part in config.IGNORED_DIRS:
                return True
        return False

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.event_type in ("created", "modified", "deleted", "moved") and not self._should_ignore(event):
            self.manager.schedule_folder_scan(self.folder_id)


class MonitoringManager:
    """Thread-safe coordinator for watchdog real-time monitoring and periodic scanning."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._running = False
        self._mode = "STOPPED"  # WATCHDOG | POLLING_FALLBACK | STOPPED
        self._observer: Optional[Any] = None
        self._periodic_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._pending_scans: Dict[int, float] = {}
        self._watches: Dict[int, Any] = {}

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def get_status(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "running": self._running,
                "mode": self._mode,
                "watchdog_available": WATCHDOG_AVAILABLE,
                "watched_folders": len(self._watches),
                "scan_interval": int(get_setting("scan_interval_seconds", str(config.DEFAULT_SCAN_INTERVAL)) or 10),
            }

    def schedule_folder_scan(self, folder_id: int) -> None:
        """Mark a folder for debounced integrity verification."""
        debounce = float(get_setting("debounce_seconds", str(config.DEFAULT_DEBOUNCE_SECONDS)) or 1.5)
        with self._lock:
            self._pending_scans[folder_id] = time.monotonic() + debounce

    def start(self) -> Dict[str, Any]:
        """Start real-time monitoring (watchdog + bounded periodic fallback/debounce worker)."""
        with self._lock:
            if self._running:
                return self.get_status()

            self._stop_event.clear()
            self._pending_scans.clear()
            use_watchdog = (
                WATCHDOG_AVAILABLE and get_setting("watchdog_enabled", "true") == "true"
            )

            with get_connection() as conn:
                folders = conn.execute(
                    "SELECT id, name, path, baseline_created_at FROM monitored_folders WHERE is_active = 1"
                ).fetchall()

            if use_watchdog:
                try:
                    observer = Observer()
                    self._watches = {}
                    for folder in folders:
                        if os.path.isdir(folder["path"]):
                            handler = _DebouncedFolderHandler(self, folder["id"], folder["path"])
                            watch = observer.schedule(handler, folder["path"], recursive=True)
                            self._watches[folder["id"]] = watch
                    observer.start()
                    self._observer = observer
                    self._mode = "WATCHDOG"
                except Exception as exc:
                    self._observer = None
                    self._watches = {}
                    self._mode = "POLLING_FALLBACK"
                    log_activity(
                        action="WATCHDOG_FALLBACK",
                        category="WARNING",
                        message=f"Watchdog observer failed, using periodic polling fallback: {exc}",
                    )
            else:
                self._mode = "POLLING_FALLBACK"

            self._running = True
            self._periodic_thread = threading.Thread(
                target=self._worker_loop,
                name="fims-monitor-worker",
                daemon=True,
            )
            self._periodic_thread.start()

            with get_connection() as conn:
                conn.execute(
                    "UPDATE monitored_folders SET monitoring_status = ? WHERE is_active = 1",
                    ("WATCHING" if self._mode == "WATCHDOG" else "POLLING",),
                )

            log_activity(
                action="MONITORING_STARTED",
                category="MONITORING",
                message=f"Automatic file monitoring started ({self._mode})",
                details=f"Watching {len(folders)} active folder(s)",
            )
            return self.get_status()

    def stop(self) -> Dict[str, Any]:
        """Stop all active filesystem watches and the background worker."""
        with self._lock:
            if not self._running:
                return self.get_status()

            self._running = False
            self._stop_event.set()
            observer = self._observer
            self._observer = None
            self._watches.clear()
            self._pending_scans.clear()

        if observer is not None:
            try:
                observer.stop()
                observer.join(timeout=3.0)
            except Exception:
                pass

        if self._periodic_thread is not None and self._periodic_thread.is_alive():
            self._periodic_thread.join(timeout=3.0)
        self._periodic_thread = None

        with self._lock:
            self._mode = "STOPPED"

        with get_connection() as conn:
            conn.execute("UPDATE monitored_folders SET monitoring_status = 'IDLE'")

        log_activity(
            action="MONITORING_STOPPED",
            category="MONITORING",
            message="Automatic file monitoring stopped",
        )
        return self.get_status()

    def refresh_watches(self) -> None:
        """Reload watches when folders are added or removed while monitoring is active."""
        if not self.is_running():
            return
        self.stop()
        self.start()

    def _worker_loop(self) -> None:
        """Single background thread handling debounced watchdog scans and periodic fallback scans."""
        last_periodic_scan = time.monotonic()

        while not self._stop_event.is_set():
            now = time.monotonic()

            # 1. Process due debounced watchdog events
            due_folders = []
            with self._lock:
                for fid, run_at in list(self._pending_scans.items()):
                    if now >= run_at:
                        due_folders.append(fid)
                        del self._pending_scans[fid]

            for fid in due_folders:
                try:
                    scan_folder(fid, trigger="watchdog")
                except RuntimeError:
                    # Folder has no baseline yet; skip silently during live watch
                    pass
                except Exception as exc:
                    log_activity(
                        action="WATCHDOG_SCAN_ERROR",
                        category="ERROR",
                        message=f"Watchdog scan error for folder ID {fid}: {exc}",
                    )

            # 2. Periodic scan interval check (also acts as fallback when watchdog is off)
            interval = max(
                3,
                int(get_setting("scan_interval_seconds", str(config.DEFAULT_SCAN_INTERVAL)) or 10),
            )
            if now - last_periodic_scan >= interval:
                last_periodic_scan = now
                if self._mode == "POLLING_FALLBACK":
                    scan_all_folders(trigger="periodic")

            self._stop_event.wait(0.5)


monitoring_manager = MonitoringManager()
