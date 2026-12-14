# FIMS – File Integrity Monitoring System

**Information Security Lab Project**

FIMS is a local, Windows-compatible File Integrity Monitoring System built with Python, Flask, `watchdog`, SQLite, and SHA-256 cryptographic hashing. It monitors user-selected folders, establishes a trusted cryptographic baseline, detects unauthorized file modifications, creations, deletions, and likely renames, generates prioritized security alerts, and exports audit reports in CSV and PDF formats.

---

## Features

- **SHA-256 Cryptographic Hashing Engine:** Streams files in 64 KB binary chunks using `hashlib.sha256()` without loading large files into memory or storing file contents.
- **Trusted Baseline Management:** Explicit baseline creation and confirmation-protected baseline reset. Normal scans never overwrite the trusted baseline.
- **Change Detection Engine:** Identifies `INTACT`, `MODIFIED`, `NEW`, `DELETED`, `RENAMED` (1-to-1 SHA-256 correlation), and `ERROR` states.
- **Real-Time & Periodic Monitoring:** Uses Python `watchdog` with debounced event coalescing and a bounded periodic polling fallback.
- **Dark SOC Dashboard:** Enterprise cybersecurity UI (`#0B1120` / `#151F30` / `#00D4FF`) with live statistics, Chart.js visualization, security alerts triage, activity timeline, and hash comparison modal.
- **Safe Demo Mode:** Isolated `demo_files/` workflow for live university lab demonstrations.
- **Audit Reporting:** Downloadable CSV and ReportLab PDF security reports.

---

## Installation Instructions (Windows)

1. Ensure Python 3.10+ is installed.
2. Open PowerShell in the `FIMS` directory:
   ```powershell
   cd "d:\7th semester\Information Security\Project Info Sec\FIMS"
   ```
3. Install dependencies:
   ```powershell
   pip install -r requirements.txt
   ```

---

## Running the Application

1. Start the Flask server:
   ```powershell
   python app.py
   ```
2. Open your browser and navigate to:
   ```
   http://127.0.0.1:5000
   ```

---

## Running the Safe Demo Mode

1. Navigate to **Folder Monitoring** (`/monitoring`).
2. Scroll to **Safe Demonstration / Lab Testing Mode** (`demo_files/`).
3. Click the buttons in order:
   1. **Create Demo Files** (creates `confidential.txt`, `employee_records.txt`, `financial_report.txt`, `system_config.txt`).
   2. **Create Baseline** (computes and stores trusted SHA-256 hashes).
   3. **Modify a Demo File** (simulates unauthorized edit to `system_config.txt`).
   4. **Create a New File** (simulates rogue `unauthorized_payload.txt`).
   5. **Delete a Demo File** (simulates deletion of `confidential.txt`).
   6. **Run Integrity Scan** (detects all changes and raises alerts).
   7. **View Detected Changes** (inspect SHA-256 comparison in File Integrity & Security Alerts).
4. Click **Reset Demo** to restore the clean baseline.

---

## Running Automated Tests

```powershell
pytest tests -v
```

---

## Security Notice & Limitations

- FIMS never executes monitored files and never stores file contents in SQLite.
- Path validation blocks drive roots, OS system directories, path traversal, and escaping symlinks.
- **Prototype Limitation:** If an attacker can modify both the monitored files and the local SQLite baseline database, integrity verification may be compromised. This local prototype does not provide tamper-proof remote storage.
