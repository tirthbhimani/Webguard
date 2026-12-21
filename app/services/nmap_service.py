"""
app/services/nmap_service.py
============================
Nmap integration service.

Runs Nmap port/service discovery against an authorized target host, parses
XML output, and stores observations as Vulnerability records.

Safety:
  - Uses an explicit argument list (NO shell=True).
  - Extracts only the hostname portion of the target URL.
  - Uses balanced timing (-T3), avoiding aggressive defaults.
  - Always leaves scan in a terminal state before returning.

Developed by Bhimani Hub.
"""

import logging
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from urllib.parse import urlparse

logger = logging.getLogger("webguard.nmap")

NMAP_TIMEOUT = 300
NMAP_DOWNLOAD_URL = "https://nmap.org/download.html"

_WINDOWS_CANDIDATES = (
    r"E:\NMap\nmap.exe",
    r"C:\Program Files (x86)\Nmap\nmap.exe",
    r"C:\Program Files\Nmap\nmap.exe",
)


def get_nmap_path() -> str | None:
    """Return the path to the nmap executable if installed, else None."""
    found = shutil.which("nmap")
    if found:
        return found
    for candidate in _WINDOWS_CANDIDATES:
        if os.path.isfile(candidate):
            return candidate
    return None


def detect_nmap() -> bool:
    """Return True if nmap is available on PATH or standard install folders."""
    return get_nmap_path() is not None


def get_nmap_version(nmap_path: str | None = None) -> str:
    """Return the detected Nmap version string, or empty string if unavailable."""
    exe = nmap_path or get_nmap_path()
    if not exe:
        return ""
    try:
        result = subprocess.run(
            [exe, "--version"],
            capture_output=True,
            timeout=10,
        )
        out = result.stdout.decode("utf-8", errors="replace").strip()
        first_line = out.splitlines()[0] if out else ""
        match = re.search(r"Nmap version\s+([\d.]+)", first_line, re.IGNORECASE)
        return match.group(1) if match else first_line[:80]
    except Exception as exc:  # noqa: BLE001
        logger.warning("nmap --version check failed: %s", exc)
        return ""


def check_nmap_health() -> dict:
    """Return structured status dictionary for the System Health Center."""
    exe = get_nmap_path()
    if not exe:
        return {
            "status": "Missing",
            "installed": False,
            "path": None,
            "version": "",
            "message": (
                "Nmap is not installed or not on PATH. "
                "Install Nmap manually from the official download page."
            ),
            "download_url": NMAP_DOWNLOAD_URL,
        }
    version = get_nmap_version(exe)
    if version:
        return {
            "status": "Installed",
            "installed": True,
            "path": exe,
            "version": version,
            "message": f"Nmap {version} detected and executable.",
            "download_url": NMAP_DOWNLOAD_URL,
        }
    return {
        "status": "Warning",
        "installed": True,
        "path": exe,
        "version": "Unknown",
        "message": "Nmap binary found, but version could not be read.",
        "download_url": NMAP_DOWNLOAD_URL,
    }


def _safe_host(target_url: str) -> str:
    """Extract and lightly validate the hostname from target_url."""
    parsed = urlparse(target_url)
    host = (parsed.hostname or "").strip()
    if not host:
        # Fallback if a plain hostname/IP was passed
        host = target_url.strip()
    if not host or host.startswith("-") or re.search(r"[\s;&|`$]", host):
        return ""
    return host


def run_nmap_scan(target_url: str, scan_id: int, app, managed_by_full: bool = False) -> dict:
    """
    Execute an Nmap scan against target_url's host.

    Returns a summary dict: {"ok": bool, "status": str, "findings": int, "error": str|None}
    """
    with app.app_context():
        from app.extensions import db
        from app.models import Scan

        scan = db.session.get(Scan, scan_id)
        if scan is None:
            logger.error("nmap: scan #%d not found", scan_id)
            return {"ok": False, "status": "FAILED", "findings": 0, "error": "Scan record not found."}

        if scan.status in scan.TERMINAL_STATUSES:
            logger.info("nmap: scan #%d already terminal (%s), skipping", scan_id, scan.status)
            return {"ok": False, "status": scan.status, "findings": 0, "error": scan.error_message}

        scan.status = Scan.STATUS_RUNNING
        scan.started_at = scan.started_at or datetime.now(timezone.utc)
        scan.scan_stage = "nmap_check"
        scan.scan_progress = 5
        db.session.commit()

        nmap_exe = get_nmap_path()
        if not nmap_exe:
            err = (
                "Nmap is not installed or not on PATH. "
                "Install Nmap from https://nmap.org/download.html and restart WebGuard."
            )
            if not managed_by_full:
                scan.status = Scan.STATUS_FAILED
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "failed"
            scan.error_message = err
            db.session.commit()
            logger.warning("nmap: not found for scan #%d", scan_id)
            return {"ok": False, "status": "FAILED", "findings": 0, "error": err}

        host = _safe_host(target_url)
        if not host:
            err = f"Could not extract a safe hostname from target URL: {target_url!r}"
            if not managed_by_full:
                scan.status = Scan.STATUS_FAILED
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "failed"
            scan.error_message = err
            db.session.commit()
            return {"ok": False, "status": "FAILED", "findings": 0, "error": err}

        scan.scan_stage = "nmap_scan"
        scan.scan_progress = 15
        db.session.commit()

        try:
            args = [
                nmap_exe,
                "-sV",          # service/version detection
                "--open",       # report only open ports
                "-T3",          # normal/non-aggressive timing
                "-oX", "-",     # XML output to stdout
                host,
            ]
            logger.info("nmap: executing scan #%d on host %s", scan_id, host)

            result = subprocess.run(
                args,
                capture_output=True,
                timeout=NMAP_TIMEOUT,
            )

            xml_output = result.stdout.decode("utf-8", errors="replace")
            stderr_output = result.stderr.decode("utf-8", errors="replace")
            scan.raw_output = xml_output[:50000]

            if result.returncode != 0 and not xml_output.strip():
                raise RuntimeError(
                    f"Nmap exited with code {result.returncode}. "
                    f"Stderr: {stderr_output[:300]}"
                )

            scan.scan_stage = "nmap_importing"
            scan.scan_progress = 45 if managed_by_full else 80
            db.session.commit()

            vuln_count = _parse_nmap_xml(xml_output, scan_id, db)

            if not managed_by_full:
                scan.status = Scan.STATUS_COMPLETE
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "complete"
                scan.scan_progress = 100
            db.session.commit()

            return {"ok": True, "status": "COMPLETE", "findings": vuln_count, "error": None}

        except subprocess.TimeoutExpired:
            err = f"Nmap scan timed out after {NMAP_TIMEOUT} seconds."
            if not managed_by_full:
                scan.status = Scan.STATUS_TIMEOUT
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "timeout"
            scan.error_message = err
            db.session.commit()
            logger.error("nmap: scan #%d timed out", scan_id)
            return {"ok": False, "status": "TIMEOUT", "findings": 0, "error": err}

        except Exception as exc:  # noqa: BLE001
            err = str(exc)
            if not managed_by_full:
                scan.status = Scan.STATUS_FAILED
                scan.completed_at = datetime.now(timezone.utc)
                scan.scan_stage = "failed"
            scan.error_message = err
            db.session.commit()
            logger.error("nmap: scan #%d failed: %s", scan_id, err)
            return {"ok": False, "status": "FAILED", "findings": 0, "error": err}


def _parse_nmap_xml(xml_text: str, scan_id: int, db) -> int:
    """Parse Nmap XML output and persist open-port observations."""
    from app.models import Vulnerability

    if not xml_text.strip():
        return 0

    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        logger.warning("nmap XML parse error: %s", exc)
        return 0

    count = 0
    for host in root.findall("host"):
        ports_elem = host.find("ports")
        if ports_elem is None:
            continue

        addr_elem = host.find("address")
        host_addr = addr_elem.get("addr", "unknown") if addr_elem is not None else "unknown"

        for port in ports_elem.findall("port"):
            state_elem = port.find("state")
            if state_elem is None or state_elem.get("state") != "open":
                continue

            portid = port.get("portid", "?")
            protocol = port.get("protocol", "tcp")

            service_elem = port.find("service")
            service_name = "unknown"
            service_product = ""
            service_version = ""
            service_extra = ""
            if service_elem is not None:
                service_name = service_elem.get("name", "unknown")
                service_product = service_elem.get("product", "")
                service_version = service_elem.get("version", "")
                service_extra = service_elem.get("extrainfo", "")

            full_service = " ".join(
                filter(None, [service_product, service_version, service_extra])
            ).strip()

            description = (
                f"Open {protocol.upper()} port {portid} observed on {host_addr} "
                f"running {service_name}"
                + (f" ({full_service})" if full_service else "")
                + ". An open port is an informational observation — confirm whether "
                "the service should be exposed and properly hardened."
            )

            vuln = Vulnerability(
                name=f"Open Port {portid}/{protocol.upper()} ({service_name})",
                description=description,
                affected_url=f"{host_addr}:{portid}/{protocol}",
                severity=Vulnerability.SEVERITY_INFO,
                confidence="High",
                scanner_source="nmap",
                category="Open Port / Service Exposure",
                owasp_category="A05:2021 – Security Misconfiguration",
                finding_classification=Vulnerability.CLASS_INFO,
                potential_impact=(
                    "Unnecessary exposed services widen the attack surface and may "
                    "reveal software versions to unauthorized users."
                ),
                solution=(
                    "1. Verify this service is required for operations. "
                    "2. Restrict access via firewall rules if it should not be exposed. "
                    "3. Keep the service patched and remove version banners where appropriate."
                ),
                verification_steps=(
                    f"Re-run an Nmap scan against {host_addr} and confirm port "
                    f"{portid}/{protocol} is filtered or closed if not required."
                ),
                scan_id=scan_id,
            )
            db.session.add(vuln)
            count += 1

    db.session.flush()
    return count
