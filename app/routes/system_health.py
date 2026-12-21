"""
app/routes/system_health.py
===========================
System Health Center routes.

Provides live status checks for Python, Flask, SQLite DB, Nmap, OWASP ZAP
(localhost only), scikit-learn, ReportLab, and key dependencies.
Never exposes SECRET_KEY, ZAP_API_KEY, passwords, or .env contents.

Developed by Bhimani Hub.
"""

from flask import Blueprint, current_app, jsonify, render_template
from flask_login import login_required

from app.services.nmap_service import check_nmap_health
from app.services.system_health_service import get_system_health
from app.services.zap_service import check_zap_health

system_health_bp = Blueprint("system_health", __name__, url_prefix="/system-health")


@system_health_bp.route("/")
@login_required
def index():
    health = get_system_health(current_app._get_current_object())
    return render_template("system_health/index.html", health=health)


@system_health_bp.route("/api/status")
@login_required
def api_status():
    health = get_system_health(current_app._get_current_object())
    return jsonify(health)


@system_health_bp.route("/api/test-nmap", methods=["POST"])
@login_required
def test_nmap():
    return jsonify(check_nmap_health())


@system_health_bp.route("/api/test-zap", methods=["POST"])
@login_required
def test_zap():
    return jsonify(
        check_zap_health(
            current_app.config.get("ZAP_BASE_URL", "http://localhost:8080"),
            current_app.config.get("ZAP_API_KEY", ""),
        )
    )
