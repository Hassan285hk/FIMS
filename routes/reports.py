"""Report generation and download routes for FIMS."""

from datetime import datetime
from flask import Blueprint, Response, render_template

from core.report_generator import generate_csv_report, generate_pdf_report
from core.scanner import get_dashboard_stats

reports_bp = Blueprint("reports", __name__)


@reports_bp.route("/reports")
def reports_page():
    """Render the Reports generation page with live preview metrics."""
    stats = get_dashboard_stats()
    return render_template("reports.html", stats=stats, active_page="reports")


@reports_bp.route("/reports/download/csv")
def download_csv():
    """Download full integrity & security summary as CSV."""
    csv_bytes = generate_csv_report()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(
        csv_bytes,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment; filename=FIMS_Report_{stamp}.csv"},
    )


@reports_bp.route("/reports/download/pdf")
def download_pdf():
    """Download formatted PDF security audit report."""
    pdf_bytes = generate_pdf_report()
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=FIMS_Security_Report_{stamp}.pdf"},
    )
