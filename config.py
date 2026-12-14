"""Central configuration for the File Integrity Monitoring System (FIMS)."""

import os
import secrets

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
LOG_DIR = os.path.join(BASE_DIR, "logs")
DEMO_DIR = os.path.join(BASE_DIR, "demo_files")
REPORTS_DIR = os.path.join(BASE_DIR, "reports_output")
SUBMISSION_DIR = os.path.join(BASE_DIR, "submission")
SCREENSHOTS_DIR = os.path.join(SUBMISSION_DIR, "screenshots")

DATABASE_PATH = os.path.join(DATA_DIR, "fims.db")
APP_LOG_PATH = os.path.join(LOG_DIR, "fims.log")

SECRET_KEY = os.environ.get("FIMS_SECRET_KEY") or secrets.token_hex(32)
HOST = "127.0.0.1"
PORT = 5000

CHUNK_SIZE = 65536  # 64 KB streaming chunks for SHA-256
DEFAULT_SCAN_INTERVAL = 10  # seconds
DEFAULT_DEBOUNCE_SECONDS = 1.5
MAX_FILE_SIZE_BYTES = 100 * 1024 * 1024  # 100 MB default safety cap

IGNORED_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".idea", ".vscode"}
IGNORED_EXTENSIONS = {".tmp", ".swp", ".swo", ".bak~"}

HIGH_PRIORITY_EXTENSIONS = {".exe", ".dll", ".bat", ".ps1", ".cmd", ".vbs", ".py", ".sh", ".sys"}
HIGH_PRIORITY_KEYWORDS = ("config", "system", "passwd", "shadow", "secret", "credential", "key")


def ensure_directories() -> None:
    """Create required runtime directories if they do not exist."""
    for directory in (DATA_DIR, LOG_DIR, DEMO_DIR, REPORTS_DIR, SUBMISSION_DIR, SCREENSHOTS_DIR):
        os.makedirs(directory, exist_ok=True)
