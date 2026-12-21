"""
app/services/zap_service.py
============================
OWASP ZAP integration service.

Uses the ZAP REST API directly via requests, strictly restricted to
localhost/loopback URLs.  Never exposes API keys in responses or logs.

Passive scanning only by default (active scanning is disabled).

Developed by Bhimani Hub.
"""

import logging
import os
import shutil
import time
from datetime import datetime, timezone

import requests

from app.config import is_localhost_url

logger = logging.getLogger("webguard.zap")

ZAP_CONNECT_TIMEOUT = 3
ZAP_SPIDER_POLL_INTERVAL = 4
ZAP_SPIDER_MAX_POLLS = 150     # 10 min max
ZAP_PSCAN_MAX_POLLS = 30       # up to ~60s polling passive scan queue
ZAP_DOWNLOAD_URL = "https://www.zaproxy.org/download/"

_WINDOWS_ZAP_CANDIDATES = (
    r"C:\Program Files\ZAP\Zed Attack Proxy\zap.bat",
    r"C:\Program Files\OWASP\Zed Attack Proxy\zap.bat",
    r"C:\Program Files (x86)\OWASP\Zed Attack Proxy\zap.bat",
)

_ZAP_RISK_MAP = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "Informational",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
    "info": "Informational",
}

_CONFIDENCE_MAP = {
    "3": "High",
    "2": "Medium",
    "1": "Low",
    "0": "False Positive",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "false positive": "False Positive",
}


def find_zap_binary() -> str | None:
    """Detect whether OWASP ZAP launcher exists locally."""
    for name in ("zap.bat", "zap.sh", "zaproxy"):
        found = shutil.which(name)
        if found:
            return found
    for candidate in _WINDOWS_ZAP_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return None


def _map_owasp_and_category(alert_name: str, cwe_id: str) -> tuple[str, str]:
    """Derive a best-effort category and OWASP Top 10 (2021) label."""
    low = (alert_name or "").lower()
    if "sql" in low or cwe_id == "CWE-89":
        return "SQL Injection", "A03:2021 – Injection"
    if "xss" in low or "cross site scripting" in low or "cross-site scripting" in low or cwe_id == "CWE-79":
        return "Cross-Site Scripting", "A03:2021 – Injection"
    if "csrf" in low or "anti-csrf" in low or "cross-site request forgery" in low or cwe_id == "CWE-352":
        return "Cross-Site Request Forgery", "A01:2021 – Broken Access Control"
    if "header" in low or "csp" in low or "content security policy" in low or "clickjacking" in low or "x-frame" in low:
        return "Missing Security Headers", "A05:2021 – Security Misconfiguration"
    if "cookie" in low or "httponly" in low or "samesite" in low or "secure flag" in low:
        return "Insecure Cookie Configuration", "A05:2021 – Security Misconfiguration"
    if "directory" in low or "listing" in low or "browsing" in low:
        return "Directory Exposure", "A05:2021 – Security Misconfiguration"
    if "server" in low or "x-powered-by" in low or "version" in low or "disclosure" in low or "banner" in low:
        return "Sensitive Information Exposure", "A05:2021 – Security Misconfiguration"
    if "tls" in low or "ssl" in low or "hsts" in low or "certificate" in low:
        return "Weak TLS Configuration", "A02:2021 – Cryptographic Failures"
    if "auth" in low or "session" in low or "password" in low:
        return "Broken Authentication", "A07:2021 – Identification and Authentication Failures"
    if "traversal" in low or "path" in low or cwe_id == "CWE-22":
        return "Path Traversal", "A01:2021 – Broken Access Control"
    if "ssrf" in low or cwe_id == "CWE-918":
        return "Server-Side Request Forgery", "A10:2021 – Server-Side Request Forgery"
    if "upload" in low or cwe_id == "CWE-434":
        return "Insecure File Upload", "A04:2021 – Insecure Design"
    return "Web Security Finding", "A05:2021 – Security Misconfiguration"


def detect_zap(base_url: str, api_key: str) -> dict:
    """
    Check if ZAP API is reachable at base_url.

    Refuses non-localhost URLs to prevent leaking API keys or SSRF.
    """
    if not is_localhost_url(base_url):
        return {
            "available": False,
            "status": "Error",
            "version": "",
            "error": (
                "ZAP_BASE_URL must point to localhost/127.0.0.1/::1 only. "
                "External ZAP API URLs are blocked for security."
            ),
        }

    try:
        resp = requests.get(
            f"{base_url.rstrip('/')}/JSON/core/view/version/",
            params={"apikey": api_key},
            timeout=ZAP_CONNECT_TIMEOUT,
        )
        if resp.status_code in (401, 403):
            return {
                "available": False,
                "status": "Error",
                "version": "",
                "error": "ZAP responded but rejected the API key (check ZAP_API_KEY in .env).",
            }
        resp.raise_for_status()
        data = resp.json()
        return {
            "available": True,
            "status": "Connected",
            "version": str(data.get("version", "unknown")),
            "error": "",
        }
    except requests.exceptions.ConnectionError:
        return {
            "available": False,
            "status": "Disconnected",
            "version": "",
            "error": f"Cannot connect to ZAP API at {base_url}. Ensure OWASP ZAP is running locally.",
        }
    except requests.exceptions.Timeout:
        return {
            "available": False,
            "status": "Disconnected",
            "version": "",
            "error": f"ZAP API connection timed out after {ZAP_CONNECT_TIMEOUT}s.",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "available": False,
            "status": "Error",
            "version": "",
            "error": f"ZAP API check error: {type(exc).__name__}",
        }


def check_zap_health(base_url: str, api_key: str) -> dict:
    """Return full ZAP installation + localhost API status without exposing API key."""
    binary = find_zap_binary()
    api_status = detect_zap(base_url, api_key)
    localhost_ok = is_localhost_url(base_url)

    return {
        "installed": binary is not None,
        "binary_path": binary,
        "install_status": "Installed" if binary else "Missing",
        "api_connected": api_status["available"],
        "api_status": api_status["status"],
        "version": api_status["version"],
        "base_url": base_url if localhost_ok else "(Blocked non-localhost URL)",
        "localhost_only": localhost_ok,
        "api_key_configured": bool(api_key),
        "message": api_status["error"] or f"Connected to OWASP ZAP {api_status['version']}.",
        "download_url": ZAP_DOWNLOAD_URL,
    }


def _is_cancelled(scan_id: int, app) -> bool:
    with app.app_context():
        from app.extensions import db
        from app.models import Scan

        scan = db.session.get(Scan, scan_id)
        return scan is None or scan.status == Scan.STATUS_CANCELLED


def run_zap_scan(target_url: str, scan_id: int, app, managed_by_full: bool = False) -> dict:
    """
    Execute a ZAP spider + passive scan and persist genuine ZAP alerts.

    Returns a summary dict: {"ok": bool, "status": str, "findings": int, "error": str|None}
    """
    with app.app_context():
        from app.extensions import db
        from app.models import Scan, Vulnerability

        scan = db.session.get(Scan, scan_id)
        if scan is None:
            logger.error("zap: scan #%d not found in DB", scan_id)
            return {"ok": False, "status": "FAILED", "findings": 0, "error": "Scan record not found."}

        if scan.status in scan.TERMINAL_STATUSES:
            logger.info("zap: scan #%d already terminal (%s), skipping", scan_id, scan.status)
            return {"ok": False, "status": scan.status, "findings": 0, "error": scan.error_message}

        base_url = app.config.get("ZAP_BASE_URL", "http://localhost:8080").rstrip("/")
        api_key = app.config.get("ZAP_API_KEY", "")

        if not is_localhost_url(base_url):
            err = "Blocked: ZAP_BASE_URL must point to localhost/127.0.0.1/::1 only."
            if not managed_by_full:
                scan.status = Scan.STATUS_FAILED
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "failed"
            scan.error_message = err
            db.session.commit()
            return {"ok": False, "status": "FAILED", "findings": 0, "error": err}

        scan.status = Scan.STATUS_RUNNING
        scan.started_at = scan.started_at or datetime.now(timezone.utc)
        scan.scan_stage = "zap_check"
        scan.scan_progress = 50 if managed_by_full else 5
        db.session.commit()

        try:
            # 1. Verify ZAP API reachability
            zap_info = detect_zap(base_url, api_key)
            if not zap_info["available"]:
                raise RuntimeError(
                    f"ZAP not available: {zap_info['error']}"
                )

            # 2. Spider target
            scan.scan_stage = "spider"
            scan.scan_progress = 55 if managed_by_full else 10
            db.session.commit()

            resp = requests.post(
                f"{base_url}/JSON/spider/action/scan/",
                data={"url": target_url, "apikey": api_key},
                timeout=30,
            )
            resp.raise_for_status()
            spider_id = resp.json().get("scan", "0")

            for _ in range(ZAP_SPIDER_MAX_POLLS):
                if _is_cancelled(scan_id, app):
                    try:
                        requests.get(
                            f"{base_url}/JSON/spider/action/stop/",
                            params={"scanId": spider_id, "apikey": api_key},
                            timeout=ZAP_CONNECT_TIMEOUT,
                        )
                    except Exception:
                        pass
                    return {"ok": False, "status": "CANCELLED", "findings": 0, "error": "Cancelled by user."}

                time.sleep(ZAP_SPIDER_POLL_INTERVAL)
                try:
                    status_resp = requests.get(
                        f"{base_url}/JSON/spider/view/status/",
                        params={"scanId": spider_id, "apikey": api_key},
                        timeout=ZAP_CONNECT_TIMEOUT,
                    )
                    progress = int(status_resp.json().get("status", 100))
                except Exception:  # noqa: BLE001
                    progress = 100

                base_pct = 55 if managed_by_full else 10
                span = 20 if managed_by_full else 45
                scan.scan_progress = base_pct + int(min(progress, 100) * span / 100)
                db.session.commit()

                if progress >= 100:
                    break

            # 3. Enable passive scanners and wait for queue to drain
            scan.scan_stage = "passive_scan"
            scan.scan_progress = 78 if managed_by_full else 65
            db.session.commit()

            try:
                requests.get(
                    f"{base_url}/JSON/pscan/action/enableAllScanners/",
                    params={"apikey": api_key},
                    timeout=ZAP_CONNECT_TIMEOUT,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning("zap: could not enable passive scanners: %s", exc)

            for _ in range(ZAP_PSCAN_MAX_POLLS):
                if _is_cancelled(scan_id, app):
                    return {"ok": False, "status": "CANCELLED", "findings": 0, "error": "Cancelled by user."}
                try:
                    ps_resp = requests.get(
                        f"{base_url}/JSON/pscan/view/recordsToScan/",
                        params={"apikey": api_key},
                        timeout=ZAP_CONNECT_TIMEOUT,
                    )
                    remaining = int(ps_resp.json().get("recordsToScan", 0))
                    if remaining <= 0:
                        break
                except Exception:
                    break
                time.sleep(2)

            # 4. Fetch alerts
            scan.scan_stage = "importing"
            scan.scan_progress = 90 if managed_by_full else 85
            db.session.commit()

            alerts_resp = requests.get(
                f"{base_url}/JSON/alert/view/alerts/",
                params={"baseurl": target_url, "apikey": api_key},
                timeout=30,
            )
            alerts_resp.raise_for_status()
            alerts = alerts_resp.json().get("alerts", [])
            scan.raw_output = (scan.raw_output or "") + "\n" + alerts_resp.text[:80000]

            for alert in alerts:
                risk_str = str(alert.get("risk", "0"))
                severity = _ZAP_RISK_MAP.get(risk_str) or _ZAP_RISK_MAP.get(
                    risk_str.lower(), "Informational"
                )

                confidence_raw = str(alert.get("confidence", "2"))
                confidence = _CONFIDENCE_MAP.get(
                    confidence_raw,
                    _CONFIDENCE_MAP.get(confidence_raw.lower(), confidence_raw.capitalize()),
                )

                cwe_raw = str(alert.get("cweid", ""))
                cwe_id = f"CWE-{cwe_raw}" if cwe_raw and cwe_raw not in ("0", "-1", "") else ""

                name = alert.get("name", "Unknown Alert")
                category, owasp_cat = _map_owasp_and_category(name, cwe_id)

                # Never blindly mark passive scanner alerts as "Confirmed"
                if confidence == "False Positive":
                    classification = Vulnerability.CLASS_FALSE_POSITIVE
                elif severity == Vulnerability.SEVERITY_INFO:
                    classification = Vulnerability.CLASS_INFO
                else:
                    classification = Vulnerability.CLASS_POTENTIAL

                vuln = Vulnerability(
                    name=name,
                    description=alert.get("description", ""),
                    affected_url=alert.get("url", target_url),
                    severity=severity,
                    confidence=confidence,
                    scanner_source="zap",
                    category=category,
                    owasp_category=owasp_cat,
                    http_method=alert.get("method", "") or None,
                    parameter=alert.get("param", "") or None,
                    finding_classification=classification,
                    solution=alert.get("solution", ""),
                    references=alert.get("reference", ""),
                    cwe_id=cwe_id,
                    plugin_id=str(alert.get("pluginId", "")),
                    request_data=alert.get("attack", ""),
                    response_data=alert.get("evidence", ""),
                    verification_steps=(
                        "Manually verify this alert in an authorized test environment "
                        "before classifying it as Confirmed or applying production changes."
                    ),
                    scan_id=scan_id,
                )
                db.session.add(vuln)

            if not managed_by_full:
                scan.status = Scan.STATUS_COMPLETE
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "complete"
                scan.scan_progress = 100
            db.session.commit()
            return {"ok": True, "status": "COMPLETE", "findings": len(alerts), "error": None}

        except Exception as exc:  # noqa: BLE001
            err = str(exc)
            if not managed_by_full:
                scan.status = Scan.STATUS_FAILED
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "failed"
            scan.error_message = err
            db.session.commit()
            logger.error("zap: scan #%d failed: %s", scan_id, err)
            return {"ok": False, "status": "FAILED", "findings": 0, "error": err}
