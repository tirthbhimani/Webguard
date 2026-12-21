"""
app/routes/http_analysis.py
============================
HTTP request/response analysis routes.

Developed by Bhimani Hub.
"""

from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models import Scan, Target, Vulnerability

http_analysis_bp = Blueprint("http_analysis", __name__, url_prefix="/http-analysis")


@http_analysis_bp.route("/<int:vuln_id>")
@login_required
def view(vuln_id: int):
    vuln = db.get_or_404(Vulnerability, vuln_id)
    scan = db.get_or_404(Scan, vuln.scan_id)
    Target.query.filter_by(
        id=scan.target_id, user_id=current_user.id
    ).first_or_404()
    return render_template("http_analysis/view.html", vuln=vuln, scan=scan)


@http_analysis_bp.route("/<int:vuln_id>/save", methods=["POST"])
@login_required
def save(vuln_id: int):
    vuln = db.get_or_404(Vulnerability, vuln_id)
    scan = db.get_or_404(Scan, vuln.scan_id)
    Target.query.filter_by(
        id=scan.target_id, user_id=current_user.id
    ).first_or_404()

    vuln.request_data = (request.form.get("request_data") or "")[:50000]
    vuln.response_data = (request.form.get("response_data") or "")[:50000]
    db.session.commit()

    flash("HTTP data saved.", "success")
    return redirect(url_for("http_analysis.view", vuln_id=vuln_id))
