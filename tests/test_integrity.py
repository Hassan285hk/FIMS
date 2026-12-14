"""Integration tests for baseline creation, change detection, reporting, and Flask routes."""

import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import config
from app import create_app
from core.integrity_monitor import (
    PathValidationError,
    add_monitored_folder,
    create_baseline,
    scan_folder,
    validate_folder_path,
)
from core.report_generator import generate_csv_report, generate_pdf_report
from database.database import get_connection, init_db


@pytest.fixture()
def temp_db(tmp_path):
    db_file = str(tmp_path / "test_fims.db")
    init_db(db_path=db_file)
    return db_file


def test_path_validation_rejects_invalid_and_root(tmp_path):
    with pytest.raises(PathValidationError):
        validate_folder_path("")
    with pytest.raises(PathValidationError):
        validate_folder_path(str(tmp_path / "nonexistent_dir"))
    with pytest.raises(PathValidationError):
        validate_folder_path("C:\\")


def test_duplicate_folder_rejected(tmp_path, temp_db):
    target = tmp_path / "monitored"
    target.mkdir()
    add_monitored_folder(str(target), db_path=temp_db)
    with pytest.raises(PathValidationError):
        add_monitored_folder(str(target), db_path=temp_db)


def test_baseline_and_change_detection(tmp_path, temp_db):
    folder = tmp_path / "secure_docs"
    folder.mkdir()
    f_intact = folder / "intact.txt"
    f_modify = folder / "config.txt"
    f_delete = folder / "secret.txt"
    f_rename_old = folder / "old_name.txt"

    f_intact.write_text("unchanged content", encoding="utf-8")
    f_modify.write_text("original config", encoding="utf-8")
    f_delete.write_text("sensitive data", encoding="utf-8")
    f_rename_old.write_text("unique renameable payload 12345", encoding="utf-8")

    reg = add_monitored_folder(str(folder), db_path=temp_db)
    folder_id = reg["id"]

    base = create_baseline(folder_id, db_path=temp_db)
    assert base["indexed_files"] == 4

    # Silent baseline overwrite must be blocked
    with pytest.raises(RuntimeError):
        create_baseline(folder_id, force_reset=False, db_path=temp_db)

    # Simulate tampering
    f_modify.write_text("tampered config!", encoding="utf-8")
    f_delete.unlink()
    f_new = folder / "rogue.txt"
    f_new.write_text("newly dropped file", encoding="utf-8")
    f_rename_new = folder / "new_name.txt"
    f_rename_old.rename(f_rename_new)

    scan = scan_folder(folder_id, trigger="pytest", db_path=temp_db)
    assert scan["intact"] == 1
    assert scan["modified"] == 1
    assert scan["deleted"] == 1
    assert scan["new"] == 1
    assert scan["renamed"] == 1
    assert scan["alerts_created"] == 4

    # Verify trusted baseline hash was NOT overwritten by scan
    with get_connection(temp_db) as conn:
        row = conn.execute(
            "SELECT sha256_hash, current_hash, integrity_status FROM file_baselines WHERE file_name = 'config.txt'"
        ).fetchone()
        assert row["integrity_status"] == "MODIFIED"
        assert row["sha256_hash"] != row["current_hash"]


def test_reports_generation(tmp_path, temp_db):
    folder = tmp_path / "rep_docs"
    folder.mkdir()
    (folder / "doc.txt").write_text("report test", encoding="utf-8")
    reg = add_monitored_folder(str(folder), db_path=temp_db)
    create_baseline(reg["id"], db_path=temp_db)

    csv_bytes = generate_csv_report(db_path=temp_db)
    assert b"FIMS - File Integrity Monitoring System Report" in csv_bytes

    pdf_bytes = generate_pdf_report(db_path=temp_db)
    assert pdf_bytes.startswith(b"%PDF-")


def test_flask_routes_smoke(tmp_path, monkeypatch):
    db_file = str(tmp_path / "flask_test.db")
    monkeypatch.setattr(config, "DATABASE_PATH", db_file)
    app = create_app()
    client = app.test_client()

    for route in ["/", "/monitoring", "/integrity", "/alerts", "/activity", "/reports", "/settings", "/api/stats"]:
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} failed with {resp.status_code}"

    assert client.get("/reports/download/csv").status_code == 200
    assert client.get("/reports/download/pdf").status_code == 200
