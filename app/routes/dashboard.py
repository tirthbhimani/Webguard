"""
app/routes/dashboard.py
========================
Dashboard route — live security posture overview from real database records.

Developed by Bhimani Hub.
"""

from flask import Blueprint, render_template
from flask_login import current_user, login_required

from app.extensions import db
from app.models import Scan, Target, Vulnerability
from app.services.ml_service import get_cluster_overview_for_user

dashboard_bp = Blueprint("dashboard", __name__)


@dashboard_bp.route("/")
@dashboard_bp.route("/dashboard")
@login_required
def index():
    """Render the main dashboard using live database metrics only."""
    targets = Target.query.filter_by(user_id=current_user.id).order_by(
        Target.created_at.desc()
    ).all()
    user_target_ids = [t.id for t in targets]

    scans = (
        Scan.query.filter(Scan.target_id.in_(user_target_ids))
        .order_by(Scan.created_at.desc())
        .all()
        if user_target_ids
        else []
    )
    user_scan_ids = [s.id for s in scans]

    completed_scans = sum(1 for s in scans if s.status == Scan.STATUS_COMPLETE)
    failed_scans = sum(1 for s in scans if s.status in (Scan.STATUS_FAILED, Scan.STATUS_TIMEOUT))
    running_scans = sum(1 for s in scans if s.status in (Scan.STATUS_RUNNING, Scan.STATUS_PENDING))

    severity_counts = {
        "Critical": 0,
        "High": 0,
        "Medium": 0,
        "Low": 0,
        "Informational": 0,
    }
    total_vulns = 0
    open_vulns = 0
    fixed_retested = 0
    critical_high = 0
    recent_vulns = []
    target_risk = []

    if user_scan_ids:
        all_vulns = (
            Vulnerability.query.filter(Vulnerability.scan_id.in_(user_scan_ids))
            .order_by(Vulnerability.found_at.desc())
            .all()
        )
        total_vulns = len(all_vulns)
        for v in all_vulns:
            sev = v.severity if v.severity in severity_counts else "Informational"
            severity_counts[sev] += 1
            if v.severity in (Vulnerability.SEVERITY_CRITICAL, Vulnerability.SEVERITY_HIGH):
                critical_high += 1
            if v.status in (Vulnerability.STATUS_OPEN, Vulnerability.STATUS_IN_PROGRESS):
                open_vulns += 1
            if v.status in (Vulnerability.STATUS_RETESTED, Vulnerability.STATUS_CLOSED):
                fixed_retested += 1

        recent_vulns = [
            v for v in all_vulns
            if v.severity in (
                Vulnerability.SEVERITY_CRITICAL,
                Vulnerability.SEVERITY_HIGH,
                Vulnerability.SEVERITY_MEDIUM,
            )
        ][:5]
        if not recent_vulns:
            recent_vulns = all_vulns[:5]

        # Build per-target risk summary
        scan_to_target = {s.id: s.target_id for s in scans}
        per_target: dict[int, dict] = {
            t.id: {
                "target": t,
                "scans": 0,
                "total": 0,
                "critical": 0,
                "high": 0,
                "medium": 0,
                "open": 0,
            }
            for t in targets
        }
        for s in scans:
            per_target[s.target_id]["scans"] += 1
        for v in all_vulns:
            tid = scan_to_target.get(v.scan_id)
            if tid in per_target:
                row = per_target[tid]
                row["total"] += 1
                if v.severity == "Critical":
                    row["critical"] += 1
                elif v.severity == "High":
                    row["high"] += 1
                elif v.severity == "Medium":
                    row["medium"] += 1
                if v.status in (Vulnerability.STATUS_OPEN, Vulnerability.STATUS_IN_PROGRESS):
                    row["open"] += 1

        for row in per_target.values():
            if row["critical"] > 0:
                row["risk_level"] = "Critical"
            elif row["high"] > 0:
                row["risk_level"] = "High"
            elif row["medium"] > 0:
                row["risk_level"] = "Medium"
            elif row["total"] > 0:
                row["risk_level"] = "Low"
            else:
                row["risk_level"] = "None"
            target_risk.append(row)
        target_risk.sort(key=lambda r: (r["critical"], r["high"], r["medium"], r["total"]), reverse=True)
    else:
        for t in targets:
            target_risk.append({
                "target": t, "scans": 0, "total": 0, "critical": 0,
                "high": 0, "medium": 0, "open": 0, "risk_level": "None",
            })

    stats = {
        "total_targets": len(targets),
        "total_scans": len(scans),
        "completed_scans": completed_scans,
        "failed_scans": failed_scans,
        "running_scans": running_scans,
        "total_vulns": total_vulns,
        "critical_high": critical_high,
        "open_vulns": open_vulns,
        "fixed_retested": fixed_retested,
    }

    ml_overview = get_cluster_overview_for_user(current_user.id)

    return render_template(
        "dashboard.html",
        stats=stats,
        severity_counts=severity_counts,
        recent_scans=scans[:5],
        recent_vulns=recent_vulns,
        target_risk=target_risk[:6],
        ml_overview=ml_overview,
    )
