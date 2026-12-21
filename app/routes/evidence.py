"""
app/routes/evidence.py
=======================
Evidence overview, upload, download, and delete routes.

Developed by Bhimani Hub.
"""

import mimetypes

import sqlalchemy
from flask import Blueprint, abort, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models import Evidence, Scan, Target, Vulnerability
from app.services.evidence_service import ALLOWED_EXTENSIONS, MAX_FILE_SIZE, get_evidence_file_path, save_evidence

evidence_bp = Blueprint("evidence", __name__, url_prefix="/evidence")


def _verify_evidence_owner(evidence: Evidence):
    scan = db.session.get(Scan, evidence.scan_id or evidence.vulnerability.scan_id)
    if scan is None:
        abort(404)
    target = Target.query.filter_by(
        id=scan.target_id, user_id=current_user.id
    ).first()
    if target is None:
        abort(403)


@evidence_bp.route("/")
@login_required
def list_evidence():
    user_target_ids = [t.id for t in Target.query.filter_by(user_id=current_user.id).all()]
    user_scan_ids = [
        s.id for s in Scan.query.filter(Scan.target_id.in_(user_target_ids)).all()
    ] if user_target_ids else []
    user_vuln_ids = [
        v.id for v in Vulnerability.query.filter(Vulnerability.scan_id.in_(user_scan_ids)).all()
    ] if user_scan_ids else []

    items = (
        Evidence.query.filter(Evidence.vulnerability_id.in_(user_vuln_ids))
        .order_by(Evidence.uploaded_at.desc())
        .all()
        if user_vuln_ids
        else []
    )
    vulns = (
        Vulnerability.query.filter(Vulnerability.scan_id.in_(user_scan_ids))
        .order_by(Vulnerability.found_at.desc())
        .all()
        if user_scan_ids
        else []
    )

    return render_template(
        "evidence/list.html",
        items=items,
        vulns=vulns,
        allowed_extensions=sorted(ALLOWED_EXTENSIONS),
        max_mb=MAX_FILE_SIZE // (1024 * 1024),
    )


@evidence_bp.route("/upload", methods=["POST"])
@login_required
def upload():
    vuln_id = request.form.get("vulnerability_id", type=int)
    scan_id = request.form.get("scan_id", type=int)
    notes = request.form.get("notes", "")

    if not vuln_id:
        flash("Vulnerability ID is required.", "danger")
        return redirect(request.referrer or url_for("evidence.list_evidence"))

    vuln = db.get_or_404(Vulnerability, vuln_id)
    scan_obj = db.session.get(Scan, vuln.scan_id)
    if scan_obj is None:
        abort(404)
    Target.query.filter_by(
        id=scan_obj.target_id, user_id=current_user.id
    ).first_or_404()

    uploaded_file = request.files.get("file")
    try:
        evidence = save_evidence(
            file=uploaded_file,
            vulnerability_id=vuln_id,
            scan_id=scan_id or vuln.scan_id,
            notes=notes,
            user_id=current_user.id,
            app=current_app._get_current_object(),
        )
        flash(f"Evidence '{evidence.original_filename}' uploaded successfully.", "success")
    except ValueError as exc:
        flash(str(exc), "danger")

    next_target = request.form.get("next")
    if next_target == "evidence":
        return redirect(url_for("evidence.list_evidence"))
    return redirect(url_for("vulnerabilities.view_vuln", vuln_id=vuln_id))


@evidence_bp.route("/<int:evidence_id>/download")
@login_required
def download(evidence_id: int):
    evidence = db.get_or_404(Evidence, evidence_id)
    _verify_evidence_owner(evidence)

    try:
        file_path = get_evidence_file_path(evidence, current_app._get_current_object())
    except ValueError:
        abort(403)

    if not file_path.exists():
        abort(404)

    mime_type, _ = mimetypes.guess_type(evidence.original_filename)
    mime_type = mime_type or "application/octet-stream"

    return send_file(
        file_path,
        mimetype=mime_type,
        as_attachment=True,
        download_name=evidence.original_filename,
    )


@evidence_bp.route("/<int:evidence_id>/delete", methods=["POST"])
@login_required
def delete(evidence_id: int):
    evidence = db.get_or_404(Evidence, evidence_id)
    _verify_evidence_owner(evidence)

    vuln_id = evidence.vulnerability_id
    try:
        file_path = get_evidence_file_path(evidence, current_app._get_current_object())
        if file_path.exists():
            file_path.unlink()
    except (OSError, ValueError):
        pass

    db.session.delete(evidence)
    db.session.commit()
    flash("Evidence deleted.", "success")
    if request.form.get("next") == "evidence":
        return redirect(url_for("evidence.list_evidence"))
    return redirect(url_for("vulnerabilities.view_vuln", vuln_id=vuln_id))
