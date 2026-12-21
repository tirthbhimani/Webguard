"""
app/services/scan_runner.py
============================
Central scan orchestrator.

Executes Nmap, ZAP, or Full (Nmap + ZAP) scans inside a background daemon
thread.  For Full scans, records per-scanner outcomes in `scan.scanner_summary`
(JSON) so a failed Nmap step is NEVER silently hidden if ZAP runs afterwards.

Lifecycle: PENDING -> RUNNING -> COMPLETE | FAILED | TIMEOUT | CANCELLED

Developed by Bhimani Hub.
"""

import json
import logging
import threading
from datetime import datetime, timezone

logger = logging.getLogger("webguard.scan_runner")


def start_scan_thread(scan_id: int, app) -> threading.Thread:
    """Start the appropriate scan in a background daemon thread."""

    def _run():
        logger.info("Scan #%d thread started", scan_id)
        try:
            _dispatch(scan_id, app)
        except Exception as exc:  # noqa: BLE001 — absolute last resort
            logger.exception("Unhandled exception in scan #%d thread", scan_id)
            _force_failed(scan_id, app, f"Unhandled thread error: {exc}")

    thread = threading.Thread(target=_run, daemon=True, name=f"scan-{scan_id}")
    thread.start()
    return thread


def _save_summary(scan_id: int, app, summary: dict, final_status: str | None = None, error_msg: str | None = None) -> None:
    with app.app_context():
        from app.extensions import db
        from app.models import Scan

        scan = db.session.get(Scan, scan_id)
        if scan is None:
            return
        scan.scanner_summary = json.dumps(summary)
        if scan.status != Scan.STATUS_CANCELLED and final_status:
            scan.status = final_status
            scan.completed_at = datetime.now(timezone.utc)
            scan.scan_stage = final_status.lower()
            if final_status == Scan.STATUS_COMPLETE:
                scan.scan_progress = 100
        if error_msg is not None:
            scan.error_message = error_msg
        db.session.commit()


def _dispatch(scan_id: int, app) -> None:
    from app.models import Scan

    with app.app_context():
        from app.extensions import db

        scan = db.session.get(Scan, scan_id)
        if scan is None:
            return
        if scan.status in Scan.TERMINAL_STATUSES:
            return
        scan_type = scan.scan_type
        target_url = scan.target.url if scan.target else ""

    if not target_url:
        _force_failed(scan_id, app, "Target URL is empty or target not found.")
        return

    summary: dict = {}

    if scan_type == Scan.TYPE_NMAP:
        from app.services.nmap_service import run_nmap_scan

        nmap_res = run_nmap_scan(target_url, scan_id, app, managed_by_full=False)
        summary["nmap"] = nmap_res
        _save_summary(scan_id, app, summary)

    elif scan_type == Scan.TYPE_ZAP:
        from app.services.zap_service import run_zap_scan

        zap_res = run_zap_scan(target_url, scan_id, app, managed_by_full=False)
        summary["zap"] = zap_res
        _save_summary(scan_id, app, summary)
        if zap_res.get("ok"):
            _trigger_ml(scan_id, app)

    elif scan_type == Scan.TYPE_FULL:
        from app.services.nmap_service import run_nmap_scan
        from app.services.zap_service import run_zap_scan

        nmap_res = run_nmap_scan(target_url, scan_id, app, managed_by_full=True)
        summary["nmap"] = nmap_res

        # Check cancellation before proceeding to ZAP
        with app.app_context():
            from app.extensions import db

            scan = db.session.get(Scan, scan_id)
            if scan is None or scan.status == Scan.STATUS_CANCELLED:
                _save_summary(scan_id, app, summary)
                return

        zap_res = run_zap_scan(target_url, scan_id, app, managed_by_full=True)
        summary["zap"] = zap_res

        # Honest aggregate outcome: NEVER hide an Nmap failure!
        errors = []
        if not nmap_res.get("ok"):
            errors.append(f"Nmap: {nmap_res.get('error') or nmap_res.get('status')}")
        if not zap_res.get("ok"):
            errors.append(f"ZAP: {zap_res.get('error') or zap_res.get('status')}")

        if nmap_res.get("ok") and zap_res.get("ok"):
            final_status = Scan.STATUS_COMPLETE
            error_msg = None
        elif not nmap_res.get("ok") and not zap_res.get("ok"):
            final_status = Scan.STATUS_FAILED
            error_msg = " | ".join(errors)
        else:
            # One scanner succeeded and the other failed: mark FAILED so users
            # are never told a Full scan succeeded when half of it did not run,
            # while still keeping findings from the scanner that succeeded.
            final_status = Scan.STATUS_FAILED
            error_msg = "Partial scan — " + " | ".join(errors)

        _save_summary(scan_id, app, summary, final_status=final_status, error_msg=error_msg)

        if zap_res.get("ok"):
            _trigger_ml(scan_id, app)

    else:
        _force_failed(scan_id, app, f"Unknown scan type: {scan_type!r}")


def _trigger_ml(scan_id: int, app) -> None:
    """Run unsupervised ML clustering after a scan completes."""
    try:
        from app.services.ml_service import cluster_vulnerabilities

        cluster_vulnerabilities(scan_id, app)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Scan #%d ML clustering failed (non-fatal): %s", scan_id, exc)


def _force_failed(scan_id: int, app, message: str) -> None:
    try:
        with app.app_context():
            from app.extensions import db
            from app.models import Scan

            scan = db.session.get(Scan, scan_id)
            if scan and scan.status not in Scan.TERMINAL_STATUSES:
                scan.status = Scan.STATUS_FAILED
                scan.error_message = message
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "failed"
                db.session.commit()
    except Exception as exc:  # noqa: BLE001
        logger.exception("Could not force-fail scan #%d: %s", scan_id, exc)


def cancel_scan(scan_id: int, app) -> bool:
    """Mark a PENDING or RUNNING scan as CANCELLED safely."""
    with app.app_context():
        from app.extensions import db
        from app.models import Scan

        scan = db.session.get(Scan, scan_id)
        if scan is None or scan.status in Scan.TERMINAL_STATUSES:
            return False
        now = datetime.now(timezone.utc)
        scan.status = Scan.STATUS_CANCELLED
        scan.cancelled_at = now
        scan.completed_at = now
        scan.scan_stage = "cancelled"
        scan.error_message = "Scan cancelled by user."
        db.session.commit()
        return True


def is_scan_running(target_id: int) -> bool:
    from app.models import Scan

    return (
        Scan.query.filter(
            Scan.target_id == target_id,
            Scan.status.in_([Scan.STATUS_RUNNING, Scan.STATUS_PENDING]),
        ).first()
        is not None
    )


def recover_stuck_scans(app) -> int:
    """Mark RUNNING scans older than SCAN_STUCK_TIMEOUT as FAILED."""
    import os

    stuck_timeout = int(os.environ.get("SCAN_STUCK_TIMEOUT", 3600))

    with app.app_context():
        from app.extensions import db
        from app.models import Scan

        cutoff = datetime.now(timezone.utc)
        stuck = Scan.query.filter_by(status=Scan.STATUS_RUNNING).all()
        recovered = 0
        for scan in stuck:
            started = scan.started_at
            if started is None:
                scan.status = Scan.STATUS_FAILED
                scan.error_message = "Scan never started (server restart?)."
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "failed"
                db.session.commit()
                recovered += 1
            else:
                if started.tzinfo is None:
                    started = started.replace(tzinfo=timezone.utc)
                elapsed = (cutoff - started).total_seconds()
                if elapsed > stuck_timeout:
                    scan.status = Scan.STATUS_FAILED
                    scan.error_message = (
                        f"Scan timed out after {int(elapsed)}s "
                        "(server restart or stuck thread)."
                    )
                    scan.completed_at = datetime.now(timezone.utc)
                    scan.scan_stage = "timeout"
                    db.session.commit()
                    recovered += 1
        return recovered
