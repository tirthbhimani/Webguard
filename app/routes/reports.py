"""
app/routes/reports.py
=====================
Report generation routes.

Developed by Bhimani Hub.
"""

from flask import Blueprint, Response, current_app, flash, redirect, render_template, url_for
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from app.extensions import db
from app.models import Scan, Target

reports_bp = Blueprint("reports", __name__, url_prefix="/reports")


@reports_bp.route("/")
@login_required
def list_reports():
    user_target_ids = [
        t.id for t in Target.query.filter_by(user_id=current_user.id).all()
    ]
    scans = (
        Scan.query.filter(
            Scan.target_id.in_(user_target_ids),
            Scan.status == Scan.STATUS_COMPLETE,
        )
        .order_by(Scan.completed_at.desc())
        .all()
        if user_target_ids
        else []
    )
    return render_template("reports/list.html", scans=scans)


@reports_bp.route("/generate/<int:scan_id>")
@login_required
def generate_report(scan_id: int):
    scan = db.get_or_404(Scan, scan_id)
    target = Target.query.filter_by(
        id=scan.target_id, user_id=current_user.id
    ).first_or_404()

    if scan.status != Scan.STATUS_COMPLETE:
        flash("Report can only be generated for completed scans.", "warning")
        return redirect(url_for("reports.list_reports"))

    try:
        from app.services.pdf_service import generate_report as build_pdf
        pdf_bytes = build_pdf(scan_id, current_app._get_current_object())
    except (RuntimeError, LookupError) as exc:
        flash(f"PDF generation failed: {exc}", "danger")
        return redirect(url_for("reports.list_reports"))

    safe_target = secure_filename(target.name) or "target"
    filename = f"webguard_scan_{scan_id}_{safe_target}.pdf"
    return Response(
        pdf_bytes,
        mimetype="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
