"""
app/routes/scans.py
===================
Scan Center, history, cancellation, status polling API, and scan comparison.

Developed by Bhimani Hub.
"""

import json

import sqlalchemy
from flask import Blueprint, current_app, flash, jsonify, redirect, render_template, request, url_for
from flask_login import current_user, login_required

from app.extensions import db
from app.models import Scan, ScanComparison, Target, Vulnerability
from app.services.nmap_service import check_nmap_health
from app.services.zap_service import check_zap_health

scans_bp = Blueprint("scans", __name__, url_prefix="/scans")


def _vuln_fingerprint(v: Vulnerability) -> tuple[str, str, str]:
    """Stable key to match findings across two scans of the same target."""
    return (
        (v.name or "").strip().lower(),
        (v.affected_url or "").strip().lower(),
        (v.cwe_id or "").strip().lower(),
    )


@scans_bp.route("/")
@login_required
def list_scans():
    targets = Target.query.filter_by(user_id=current_user.id).order_by(Target.name.asc()).all()
    user_target_ids = [t.id for t in targets]

    target_filter = request.args.get("target_id", type=int)
    status_filter = request.args.get("status", "").strip().upper()

    query = Scan.query.filter(Scan.target_id.in_(user_target_ids)) if user_target_ids else Scan.query.filter(sqlalchemy.false())
    if target_filter and target_filter in user_target_ids:
        query = query.filter_by(target_id=target_filter)
    if status_filter in {"PENDING", "RUNNING", "COMPLETE", "FAILED", "TIMEOUT", "CANCELLED"}:
        query = query.filter_by(status=status_filter)

    scans = query.order_by(Scan.created_at.desc()).all()
    return render_template(
        "scans/list.html",
        scans=scans,
        targets=targets,
        target_filter=target_filter,
        status_filter=status_filter,
    )


@scans_bp.route("/start", methods=["GET", "POST"])
@login_required
def start_scan():
    authorized_targets = Target.query.filter_by(
        user_id=current_user.id, authorized=True
    ).order_by(Target.name.asc()).all()

    nmap_health = check_nmap_health()
    zap_health = check_zap_health(
        current_app.config.get("ZAP_BASE_URL", "http://localhost:8080"),
        current_app.config.get("ZAP_API_KEY", ""),
    )

    if request.method == "POST":
        target_id = request.form.get("target_id", type=int)
        scan_type = request.form.get("scan_type", "").strip()
        confirm_auth = request.form.get("confirm_auth") == "1"

        valid_types = [Scan.TYPE_NMAP, Scan.TYPE_ZAP, Scan.TYPE_FULL]
        if scan_type not in valid_types:
            flash("Invalid scan type selected.", "danger")
            return render_template(
                "scans/start.html", targets=authorized_targets,
                nmap_health=nmap_health, zap_health=zap_health,
            )

        target = Target.query.filter_by(
            id=target_id, user_id=current_user.id
        ).first()
        if target is None:
            flash("Target not found or does not belong to you.", "danger")
            return render_template(
                "scans/start.html", targets=authorized_targets,
                nmap_health=nmap_health, zap_health=zap_health,
            )

        if not target.authorized:
            flash(
                "This target is not marked as authorized. "
                "Edit the target and confirm authorization before scanning.",
                "danger",
            )
            return render_template(
                "scans/start.html", targets=authorized_targets,
                nmap_health=nmap_health, zap_health=zap_health,
            )

        from app.services.scan_runner import is_scan_running, start_scan_thread
        if is_scan_running(target_id):
            flash(
                "A scan is already running for this target. "
                "Wait for it to complete or cancel it before starting another.",
                "warning",
            )
            return render_template(
                "scans/start.html", targets=authorized_targets,
                nmap_health=nmap_health, zap_health=zap_health,
            )

        if "confirm_auth" in request.form and not confirm_auth:
            flash("Please confirm authorization for this scan run.", "danger")
            return render_template(
                "scans/start.html", targets=authorized_targets,
                nmap_health=nmap_health, zap_health=zap_health,
            )

        scan = Scan(
            scan_type=scan_type,
            status=Scan.STATUS_PENDING,
            target_id=target.id,
            authorization_confirmed=confirm_auth or target.authorized,
        )
        db.session.add(scan)
        db.session.commit()

        start_scan_thread(scan.id, current_app._get_current_object())

        flash(f"Scan #{scan.id} queued for {target.name}.", "success")
        return redirect(url_for("scans.view_scan", scan_id=scan.id))

    return render_template(
        "scans/start.html",
        targets=authorized_targets,
        nmap_health=nmap_health,
        zap_health=zap_health,
    )


@scans_bp.route("/<int:scan_id>")
@login_required
def view_scan(scan_id: int):
    scan = db.get_or_404(Scan, scan_id)
    target = Target.query.filter_by(
        id=scan.target_id, user_id=current_user.id
    ).first_or_404()

    vulnerabilities = scan.vulnerabilities.order_by(
        sqlalchemy.text(
            "CASE severity "
            "WHEN 'Critical' THEN 1 "
            "WHEN 'High' THEN 2 "
            "WHEN 'Medium' THEN 3 "
            "WHEN 'Low' THEN 4 "
            "ELSE 5 END"
        )
    ).all()

    nmap_vulns = [v for v in vulnerabilities if (v.scanner_source or "").lower() == "nmap"]
    zap_vulns = [v for v in vulnerabilities if (v.scanner_source or "").lower() == "zap"]
    other_vulns = [
        v for v in vulnerabilities
        if (v.scanner_source or "").lower() not in ("nmap", "zap")
    ]

    scanner_summary = {}
    if scan.scanner_summary:
        try:
            scanner_summary = json.loads(scan.scanner_summary)
        except Exception:
            scanner_summary = {}

    # Other scans of same target for quick comparison
    sibling_scans = (
        Scan.query.filter(Scan.target_id == target.id, Scan.id != scan.id)
        .order_by(Scan.created_at.desc())
        .all()
    )

    return render_template(
        "scans/detail.html",
        scan=scan,
        target=target,
        vulnerabilities=vulnerabilities,
        nmap_vulns=nmap_vulns,
        zap_vulns=zap_vulns,
        other_vulns=other_vulns,
        scanner_summary=scanner_summary,
        sibling_scans=sibling_scans,
    )


@scans_bp.route("/<int:scan_id>/cancel", methods=["POST"])
@login_required
def cancel(scan_id: int):
    scan = db.get_or_404(Scan, scan_id)
    Target.query.filter_by(id=scan.target_id, user_id=current_user.id).first_or_404()

    from app.services.scan_runner import cancel_scan
    if cancel_scan(scan_id, current_app._get_current_object()):
        flash(f"Scan #{scan_id} cancelled.", "info")
    else:
        flash(f"Scan #{scan_id} is already in terminal state ({scan.status}).", "warning")
    return redirect(url_for("scans.view_scan", scan_id=scan_id))


@scans_bp.route("/compare", methods=["GET"])
@login_required
def compare_scans():
    user_targets = Target.query.filter_by(user_id=current_user.id).order_by(Target.name.asc()).all()
    user_target_ids = [t.id for t in user_targets]
    all_scans = (
        Scan.query.filter(Scan.target_id.in_(user_target_ids))
        .order_by(Scan.created_at.desc())
        .all()
        if user_target_ids
        else []
    )

    old_id = request.args.get("old_id", type=int)
    new_id = request.args.get("new_id", type=int)
    comparison = None
    error = None

    if old_id and new_id:
        old_scan = db.session.get(Scan, old_id)
        new_scan = db.session.get(Scan, new_id)
        if not old_scan or not new_scan:
            error = "One or both selected scans could not be found."
        elif old_scan.target_id not in user_target_ids or new_scan.target_id not in user_target_ids:
            error = "You do not have permission to compare those scans."
        elif old_scan.id == new_scan.id:
            error = "Select two different scans to compare."
        elif old_scan.target_id != new_scan.target_id:
            error = "Scan comparison requires two scans of the SAME target."
        else:
            old_map = {_vuln_fingerprint(v): v for v in old_scan.vulnerabilities.all()}
            new_map = {_vuln_fingerprint(v): v for v in new_scan.vulnerabilities.all()}

            new_keys = set(new_map.keys()) - set(old_map.keys())
            resolved_keys = set(old_map.keys()) - set(new_map.keys())
            recurring_keys = set(old_map.keys()) & set(new_map.keys())

            severity_changes = []
            for k in sorted(recurring_keys):
                ov, nv = old_map[k], new_map[k]
                if ov.severity != nv.severity:
                    severity_changes.append({
                        "name": nv.name,
                        "url": nv.affected_url,
                        "old_severity": ov.severity,
                        "new_severity": nv.severity,
                        "new_id": nv.id,
                    })

            # Persist comparison snapshot safely
            record = ScanComparison.query.filter_by(
                scan_id_old=old_scan.id, scan_id_new=new_scan.id
            ).first()
            if record is None:
                record = ScanComparison(
                    scan_id_old=old_scan.id,
                    scan_id_new=new_scan.id,
                )
                db.session.add(record)
            record.new_findings = len(new_keys)
            record.resolved_findings = len(resolved_keys)
            record.recurring_findings = len(recurring_keys)
            db.session.commit()

            comparison = {
                "old_scan": old_scan,
                "new_scan": new_scan,
                "target": old_scan.target,
                "new_vulns": [new_map[k] for k in sorted(new_keys)],
                "resolved_vulns": [old_map[k] for k in sorted(resolved_keys)],
                "recurring_vulns": [new_map[k] for k in sorted(recurring_keys)],
                "severity_changes": severity_changes,
            }

    recent_comparisons = (
        ScanComparison.query.order_by(ScanComparison.compared_at.desc()).limit(10).all()
    )
    visible_comparisons = []
    scan_ids_set = {s.id for s in all_scans}
    for c in recent_comparisons:
        if c.scan_id_old in scan_ids_set and c.scan_id_new in scan_ids_set:
            visible_comparisons.append(c)

    return render_template(
        "scans/compare.html",
        scans=all_scans,
        old_id=old_id,
        new_id=new_id,
        comparison=comparison,
        error=error,
        recent_comparisons=visible_comparisons,
    )


@scans_bp.route("/api/<int:scan_id>/status")
@login_required
def scan_status_api(scan_id: int):
    scan = db.get_or_404(Scan, scan_id)
    Target.query.filter_by(
        id=scan.target_id, user_id=current_user.id
    ).first_or_404()

    return jsonify({
        "status": scan.status,
        "is_terminal": scan.status in Scan.TERMINAL_STATUSES,
        "progress": scan.scan_progress,
        "stage": scan.scan_stage,
        "vuln_count": scan.vulnerabilities.count(),
        "started_at": scan.started_at.isoformat() if scan.started_at else None,
        "completed_at": scan.completed_at.isoformat() if scan.completed_at else None,
        "error": scan.error_message,
    })


@scans_bp.route("/admin/recover-stuck", methods=["POST"])
@login_required
def recover_stuck():
    if not current_user.is_admin:
        flash("Only administrators can trigger stuck-scan recovery.", "danger")
        return redirect(url_for("scans.list_scans"))
    from app.services.scan_runner import recover_stuck_scans
    n = recover_stuck_scans(current_app._get_current_object())
    flash(f"Recovered {n} stuck scan(s).", "success" if n > 0 else "info")
    return redirect(url_for("scans.list_scans"))
