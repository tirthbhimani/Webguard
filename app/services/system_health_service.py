"""
app/services/system_health_service.py
=====================================
System Health diagnostics for BHIMANI HUB WebGuard.

Checks runtime environment, database connectivity, external scanner tools
(Nmap and OWASP ZAP), ML and PDF libraries, and key Python dependencies.

Security:
  - NEVER returns SECRET_KEY, ZAP_API_KEY, passwords, or .env contents.
  - Only checks localhost ZAP API connectivity.

Developed by Bhimani Hub.
"""

import importlib.metadata
import platform
import sys

from app.services.nmap_service import NMAP_DOWNLOAD_URL, check_nmap_health
from app.services.zap_service import ZAP_DOWNLOAD_URL, check_zap_health


_REQUIRED_PACKAGES = [
    ("Flask", "Web framework"),
    ("Flask-SQLAlchemy", "ORM integration"),
    ("SQLAlchemy", "Database toolkit"),
    ("Flask-Login", "Session authentication"),
    ("Flask-WTF", "CSRF & form handling"),
    ("WTForms", "Form validation"),
    ("Werkzeug", "WSGI & password hashing"),
    ("python-dotenv", "Environment variable loading"),
    ("reportlab", "PDF report generation"),
    ("scikit-learn", "ML clustering (TF-IDF + K-Means)"),
    ("pandas", "Dataset handling"),
    ("numpy", "Numerical computing"),
    ("requests", "ZAP REST API client"),
]


def _package_version(dist_name: str) -> str | None:
    try:
        return importlib.metadata.version(dist_name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _check_database(app) -> dict:
    try:
        from app.extensions import db

        with app.app_context():
            db.session.execute(db.text("SELECT 1"))
            inspector = db.inspect(db.engine)
            tables = sorted(inspector.get_table_names())
        return {
            "status": "Connected",
            "ok": True,
            "tables": tables,
            "table_count": len(tables),
            "message": f"SQLite database connected ({len(tables)} tables).",
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "status": "Error",
            "ok": False,
            "tables": [],
            "table_count": 0,
            "message": f"Database check failed: {type(exc).__name__}",
        }


def _check_ml() -> dict:
    try:
        import sklearn  # noqa: F401
        from sklearn.cluster import KMeans  # noqa: F401
        from sklearn.feature_extraction.text import TfidfVectorizer  # noqa: F401

        ver = _package_version("scikit-learn") or getattr(sklearn, "__version__", "unknown")
        return {
            "status": "Installed",
            "ok": True,
            "version": ver,
            "message": f"scikit-learn {ver} ready (TF-IDF + K-Means).",
        }
    except ImportError:
        return {
            "status": "Missing",
            "ok": False,
            "version": "",
            "message": "scikit-learn is not installed. ML clustering is disabled.",
        }


def _check_pdf() -> dict:
    try:
        import reportlab  # noqa: F401

        ver = _package_version("reportlab") or getattr(reportlab, "Version", "unknown")
        return {
            "status": "Installed",
            "ok": True,
            "version": ver,
            "message": f"ReportLab {ver} ready for PDF generation.",
        }
    except ImportError:
        return {
            "status": "Missing",
            "ok": False,
            "version": "",
            "message": "ReportLab is not installed. PDF export is disabled.",
        }


def get_system_health(app) -> dict:
    """Gather a complete, secret-safe health report for the platform."""
    flask_ver = _package_version("Flask") or "unknown"
    db_health = _check_database(app)
    nmap_health = check_nmap_health()
    zap_health = check_zap_health(
        app.config.get("ZAP_BASE_URL", "http://localhost:8080"),
        app.config.get("ZAP_API_KEY", ""),
    )
    ml_health = _check_ml()
    pdf_health = _check_pdf()

    deps = []
    missing_deps = 0
    for pkg, purpose in _REQUIRED_PACKAGES:
        ver = _package_version(pkg)
        installed = ver is not None
        if not installed:
            missing_deps += 1
        deps.append({
            "name": pkg,
            "purpose": purpose,
            "version": ver or "Not installed",
            "status": "Installed" if installed else "Missing",
        })

    # Overall summary status
    if not db_health["ok"] or not pdf_health["ok"] or missing_deps > 0:
        overall = "Warning"
    elif not nmap_health["installed"] or not zap_health["api_connected"]:
        overall = "Warning"
    else:
        overall = "Connected"

    return {
        "overall": overall,
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "executable": sys.executable,
            "platform": f"{platform.system()} {platform.release()}",
            "status": "Installed",
        },
        "flask": {
            "version": flask_ver,
            "env": "Testing" if app.config.get("TESTING") else ("Development" if app.debug else "Production"),
            "csrf_enabled": bool(app.config.get("WTF_CSRF_ENABLED")),
            "active_scan_enabled": bool(app.config.get("ENABLE_ACTIVE_SCAN", False)),
            "status": "Connected",
        },
        "database": db_health,
        "nmap": nmap_health,
        "zap": zap_health,
        "ml": ml_health,
        "pdf": pdf_health,
        "dependencies": deps,
        "downloads": {
            "nmap": NMAP_DOWNLOAD_URL,
            "zap": ZAP_DOWNLOAD_URL,
        },
    }
