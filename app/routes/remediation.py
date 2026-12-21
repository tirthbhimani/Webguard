"""
app/routes/remediation.py
=========================
Remediation Center routes.

Developed by Bhimani Hub.
"""

from flask import Blueprint, abort, render_template, request
from flask_login import login_required

from app.services.remediation_service import get_all_guides, get_guide_by_slug

remediation_bp = Blueprint("remediation", __name__, url_prefix="/remediation")


@remediation_bp.route("/")
@login_required
def index():
    q = (request.args.get("q") or "").strip().lower()
    guides = get_all_guides()
    if q:
        guides = [
            g for g in guides
            if q in g["title"].lower()
            or q in g["cwe"].lower()
            or q in g["owasp"].lower()
            or q in g["summary"].lower()
        ]
    return render_template("remediation/index.html", guides=guides, search_query=q)


@remediation_bp.route("/<slug>")
@login_required
def detail(slug: str):
    guide = get_guide_by_slug(slug)
    if guide is None:
        abort(404)
    return render_template("remediation/detail.html", guide=guide)
