"""
app/routes/vulnerabilities.py
==============================
Vulnerability Intelligence & Remediation Tracking routes.

Features:
  - Filters: severity (Critical..Informational), status, target, category,
    scanner source, classification, and text search.
  - Sorting and pagination.
  - Full remediation workflow: Open -> In Progress -> Fixed -> Retested -> Closed
    plus False Positive and Accepted Risk.
  - Enforces recorded retest verification before allowing Retested or Closed.
  - Records full RemediationHistory audit trail.

Developed by Bhimani Hub.
"""

from datetime import datetime, timezone

import sqlalchemy
from flask import Blueprint, flash, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models import RemediationHistory, Scan, Target, Vulnerability
from app.services.remediation_service import find_guide_for_vulnerability

vulns_bp = Blueprint("vulnerabilities", __name__, url_prefix="/vulnerabilities")

PER_PAGE = 15


@vulns_bp.route("/")
@login_required
def list_vulns():
    user_targets = Target.query.filter_by(user_id=current_user.id).order_by(Target.name.asc()).all()
    user_target_ids = [t.id for t in user_targets]
    user_scans = (
        Scan.query.filter(Scan.target_id.in_(user_target_ids)).all()
        if user_target_ids
        else []
    )
    user_scan_ids = [s.id for s in user_scans]

    severity_filter = request.args.get("severity", "").strip()
    status_filter = request.args.get("status", "").strip()
    target_filter = request.args.get("target_id", type=int)
    category_filter = request.args.get("category", "").strip()
    source_filter = request.args.get("source", "").strip().lower()
    class_filter = request.args.get("classification", "").strip()
    search_query = request.args.get("q", "").strip()
    sort_by = request.args.get("sort", "severity").strip()
    page = max(1, request.args.get("page", 1, type=int) or 1)

    if user_scan_ids:
        query = Vulnerability.query.filter(Vulnerability.scan_id.in_(user_scan_ids))
    else:
        query = Vulnerability.query.filter(sqlalchemy.false())

    if severity_filter in Vulnerability.ALL_SEVERITIES:
        query = query.filter_by(severity=severity_filter)
    if status_filter in Vulnerability.ALL_STATUSES or status_filter == Vulnerability.STATUS_RESOLVED:
        query = query.filter_by(status=status_filter)
    if target_filter and target_filter in user_target_ids:
        matching_scan_ids = [s.id for s in user_scans if s.target_id == target_filter]
        query = query.filter(Vulnerability.scan_id.in_(matching_scan_ids)) if matching_scan_ids else query.filter(sqlalchemy.false())
    if category_filter:
        query = query.filter_by(category=category_filter)
    if source_filter in ("nmap", "zap", "manual"):
        query = query.filter_by(scanner_source=source_filter)
    if class_filter in Vulnerability.ALL_CLASSIFICATIONS:
        query = query.filter_by(finding_classification=class_filter)
    if search_query:
        like = f"%{search_query}%"
        query = query.filter(
            db.or_(
                Vulnerability.name.ilike(like),
                Vulnerability.description.ilike(like),
                Vulnerability.affected_url.ilike(like),
                Vulnerability.cwe_id.ilike(like),
                Vulnerability.category.ilike(like),
            )
        )

    sev_order = sqlalchemy.text(
        "CASE severity "
        "WHEN 'Critical' THEN 1 "
        "WHEN 'High' THEN 2 "
        "WHEN 'Medium' THEN 3 "
        "WHEN 'Low' THEN 4 "
        "ELSE 5 END"
    )
    if sort_by == "newest":
        query = query.order_by(Vulnerability.found_at.desc())
    elif sort_by == "oldest":
        query = query.order_by(Vulnerability.found_at.asc())
    elif sort_by == "name":
        query = query.order_by(Vulnerability.name.asc())
    elif sort_by == "status":
        query = query.order_by(Vulnerability.status.asc(), sev_order)
    else:
        sort_by = "severity"
        query = query.order_by(sev_order, Vulnerability.found_at.desc())

    pagination = query.paginate(page=page, per_page=PER_PAGE, error_out=False)

    # Distinct categories available for filter dropdown
    categories = []
    if user_scan_ids:
        cat_rows = (
            db.session.query(Vulnerability.category)
            .filter(Vulnerability.scan_id.in_(user_scan_ids), Vulnerability.category.isnot(None))
            .distinct()
            .order_by(Vulnerability.category.asc())
            .all()
        )
        categories = [r[0] for r in cat_rows if r[0]]

    return render_template(
        "vulnerabilities/list.html",
        vulns=pagination.items,
        pagination=pagination,
        targets=user_targets,
        categories=categories,
        all_severities=Vulnerability.ALL_SEVERITIES,
        all_statuses=Vulnerability.ALL_STATUSES,
        all_classifications=Vulnerability.ALL_CLASSIFICATIONS,
        severity_filter=severity_filter,
        status_filter=status_filter,
        target_filter=target_filter,
        category_filter=category_filter,
        source_filter=source_filter,
        class_filter=class_filter,
        search_query=search_query,
        sort_by=sort_by,
    )


@vulns_bp.route("/<int:vuln_id>")
@login_required
def view_vuln(vuln_id: int):
    vuln = db.get_or_404(Vulnerability, vuln_id)
    scan = db.get_or_404(Scan, vuln.scan_id)
    target = Target.query.filter_by(
        id=scan.target_id, user_id=current_user.id
    ).first_or_404()

    evidence_list = vuln.evidence_files.all()
    history = vuln.remediation_history.all()
    guide = find_guide_for_vulnerability(vuln)

    # Newer scans of the same target eligible for retest verification
    retest_scans = (
        Scan.query.filter(
            Scan.target_id == target.id,
            Scan.id != scan.id,
            Scan.status == Scan.STATUS_COMPLETE,
        )
        .order_by(Scan.completed_at.desc())
        .all()
    )

    return render_template(
        "vulnerabilities/detail.html",
        vuln=vuln,
        scan=scan,
        target=target,
        evidence_list=evidence_list,
        history=history,
        guide=guide,
        retest_scans=retest_scans,
        all_statuses=Vulnerability.ALL_STATUSES,
        retest_options=Vulnerability.RETEST_OPTIONS,
        all_classifications=Vulnerability.ALL_CLASSIFICATIONS,
    )


@vulns_bp.route("/<int:vuln_id>/status", methods=["POST"])
@login_required
def update_status(vuln_id: int):
    vuln = db.get_or_404(Vulnerability, vuln_id)
    scan = db.get_or_404(Scan, vuln.scan_id)
    Target.query.filter_by(
        id=scan.target_id, user_id=current_user.id
    ).first_or_404()

    new_status = (request.form.get("status") or "").strip()
    notes = (request.form.get("remediation_notes") or "").strip()[:2000]
    retest_result = (request.form.get("retest_result") or "").strip()
    retest_scan_id = request.form.get("retest_scan_id", type=int)
    new_classification = (request.form.get("finding_classification") or "").strip()

    allowed_statuses = list(Vulnerability.ALL_STATUSES) + [Vulnerability.STATUS_RESOLVED]
    if new_status not in allowed_statuses:
        flash("Invalid status value.", "danger")
        return redirect(url_for("vulnerabilities.view_vuln", vuln_id=vuln_id))

    # Enforce verification before allowing Retested or Closed
    if new_status in Vulnerability.VERIFICATION_REQUIRED_STATUSES:
        effective_retest = retest_result or (vuln.retest_result or "")
        if not effective_retest:
            flash(
                f"Cannot mark finding as '{new_status}' without a recorded retest verification result. "
                "Select a retest result (or verify against a newer scan) first.",
                "warning",
            )
            return redirect(url_for("vulnerabilities.view_vuln", vuln_id=vuln_id))

    # If a retest scan was chosen, verify ownership and compare findings
    auto_note = ""
    if retest_scan_id:
        rscan = db.session.get(Scan, retest_scan_id)
        if rscan is None or rscan.target_id != scan.target_id:
            flash("Selected retest scan does not belong to this target.", "danger")
            return redirect(url_for("vulnerabilities.view_vuln", vuln_id=vuln_id))

        target_fp = ((vuln.name or "").strip().lower(), (vuln.affected_url or "").strip().lower())
        still_present = any(
            ((rv.name or "").strip().lower(), (rv.affected_url or "").strip().lower()) == target_fp
            for rv in rscan.vulnerabilities.all()
        )
        if still_present:
            retest_result = Vulnerability.RETEST_STILL_VULNERABLE
            auto_note = f"Automated check vs Scan #{rscan.id}: matching finding still present."
            if new_status in (Vulnerability.STATUS_RETESTED, Vulnerability.STATUS_CLOSED):
                new_status = Vulnerability.STATUS_OPEN
                flash(
                    f"Scan #{rscan.id} still reports this finding — status kept Open instead of closing.",
                    "warning",
                )
        else:
            retest_result = Vulnerability.RETEST_FIXED_VERIFIED
            auto_note = f"Automated check vs Scan #{rscan.id}: finding not detected in newer scan."

    old_status = vuln.status
    now = datetime.now(timezone.utc)
    vuln.status = new_status
    vuln.remediation_updated_at = now
    if notes:
        vuln.remediation_notes = notes
    if new_classification in Vulnerability.ALL_CLASSIFICATIONS:
        vuln.finding_classification = new_classification
    if retest_result in Vulnerability.RETEST_OPTIONS:
        vuln.retest_result = retest_result
        vuln.retest_date = now
        if auto_note:
            vuln.retest_notes = f"{auto_note} {notes}".strip()
        elif notes:
            vuln.retest_notes = notes
    if retest_scan_id:
        vuln.retested_scan_id = retest_scan_id

    history_entry = RemediationHistory(
        vulnerability_id=vuln.id,
        user_id=current_user.id,
        old_status=old_status,
        new_status=new_status,
        notes=(f"{auto_note} {notes}").strip(),
        retest_result=retest_result or vuln.retest_result,
        retest_scan_id=retest_scan_id,
        changed_at=now,
    )
    db.session.add(history_entry)
    db.session.commit()

    flash(f"Remediation status updated: {old_status} → {new_status}.", "success")
    return redirect(url_for("vulnerabilities.view_vuln", vuln_id=vuln_id))
