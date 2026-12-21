"""
app/routes/ml_insights.py
=========================
ML Vulnerability Clustering & Reference Dataset Insights routes.

Developed by Bhimani Hub.
"""

from flask import Blueprint, render_template
from flask_login import current_user, login_required

from app.services.ml_service import get_cluster_overview_for_user, load_reference_dataset

ml_bp = Blueprint("ml_insights", __name__, url_prefix="/ml-insights")


@ml_bp.route("/")
@login_required
def index():
    user_clustering = get_cluster_overview_for_user(current_user.id)
    dataset = load_reference_dataset()
    return render_template(
        "ml_insights/index.html",
        user_clustering=user_clustering,
        dataset=dataset,
    )
