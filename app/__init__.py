"""
app/__init__.py
===============
Flask Application Factory.

Creates the Flask app, loads configuration, initializes extensions, runs
non-destructive schema migrations, attaches security response headers,
registers blueprints and custom error handlers, and recovers stuck scans.

Developed by Bhimani Hub.
"""

import logging
import os
import pathlib

from dotenv import load_dotenv
from flask import Flask, render_template

from app.config import CONFIG_MAP, DevelopmentConfig

load_dotenv()


def run_migrations(app: Flask) -> None:
    """
    Non-destructively ensure the SQLite schema is up to date.

    - Calls db.create_all() to create any new tables (e.g. remediation_history).
    - Adds missing nullable/defaulted columns via ALTER TABLE without
      modifying or deleting any existing records.
    """
    with app.app_context():
        from app.extensions import db
        from app import models  # noqa: F401

        db.create_all()

        inspector = db.inspect(db.engine)
        existing_tables = set(inspector.get_table_names())

        vuln_new_cols = {
            "ml_cluster": "INTEGER",
            "ml_cluster_label": "VARCHAR(128)",
            "request_data": "TEXT",
            "response_data": "TEXT",
            "plugin_id": "VARCHAR(32)",
            "scanner_source": "VARCHAR(32)",
            "category": "VARCHAR(64)",
            "owasp_category": "VARCHAR(64)",
            "http_method": "VARCHAR(16)",
            "parameter": "VARCHAR(128)",
            "finding_classification": "VARCHAR(32) DEFAULT 'Potential'",
            "potential_impact": "TEXT",
            "verification_steps": "TEXT",
            "remediation_notes": "TEXT",
            "remediation_updated_at": "DATETIME",
            "retest_result": "VARCHAR(32)",
            "retest_date": "DATETIME",
            "retest_notes": "TEXT",
            "retested_scan_id": "INTEGER",
        }

        scan_new_cols = {
            "scan_stage": "VARCHAR(64)",
            "scan_progress": "INTEGER",
            "authorization_confirmed": "BOOLEAN DEFAULT 0",
            "scanner_summary": "TEXT",
            "cancelled_at": "DATETIME",
        }

        with db.engine.connect() as conn:
            if "vulnerabilities" in existing_tables:
                existing_v = {c["name"] for c in inspector.get_columns("vulnerabilities")}
                for col_name, col_type in vuln_new_cols.items():
                    if col_name not in existing_v:
                        conn.execute(
                            db.text(
                                f"ALTER TABLE vulnerabilities ADD COLUMN {col_name} {col_type}"
                            )
                        )

            if "scans" in existing_tables:
                existing_s = {c["name"] for c in inspector.get_columns("scans")}
                for col_name, col_type in scan_new_cols.items():
                    if col_name not in existing_s:
                        conn.execute(
                            db.text(
                                f"ALTER TABLE scans ADD COLUMN {col_name} {col_type}"
                            )
                        )
            conn.commit()


def create_app(config_name: str | None = None) -> Flask:
    """Build and return a configured Flask application."""
    root = pathlib.Path(__file__).parent.parent
    app = Flask(
        __name__,
        instance_relative_config=True,
        static_folder=str(root / "static"),
        template_folder=str(root / "app" / "templates"),
    )

    os.makedirs(app.instance_path, exist_ok=True)

    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    config_class = CONFIG_MAP.get(config_name, DevelopmentConfig)
    app.config.from_object(config_class)

    # Refuse unsafe fallback SECRET_KEY in production mode
    if config_name == "production":
        env_sk = os.environ.get("SECRET_KEY")
        sk = env_sk if env_sk is not None else app.config.get("SECRET_KEY", "")
        if not sk or sk == "dev-fallback-change-in-production" or len(sk) < 16:
            raise RuntimeError(
                "Unsafe production SECRET_KEY. Set a strong random SECRET_KEY in .env."
            )
        app.config["SECRET_KEY"] = sk

    app.config.setdefault(
        "UPLOAD_FOLDER", os.path.join(app.instance_path, "evidence")
    )

    # Extensions
    from app.extensions import csrf, db, login_manager

    db.init_app(app)
    login_manager.init_app(app)
    csrf.init_app(app)

    from app.models import User

    @login_manager.user_loader
    def load_user(user_id: str):
        try:
            return db.session.get(User, int(user_id))
        except (TypeError, ValueError):
            return None

    # Security response headers
    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault(
            "Referrer-Policy", "strict-origin-when-cross-origin"
        )
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        return response

    # Non-destructive schema migrations
    run_migrations(app)

    # Register blueprints
    from app.routes.auth import auth_bp
    from app.routes.dashboard import dashboard_bp
    from app.routes.evidence import evidence_bp
    from app.routes.http_analysis import http_analysis_bp
    from app.routes.ml_insights import ml_bp
    from app.routes.remediation import remediation_bp
    from app.routes.reports import reports_bp
    from app.routes.scans import scans_bp
    from app.routes.settings import settings_bp
    from app.routes.system_health import system_health_bp
    from app.routes.targets import targets_bp
    from app.routes.vulnerabilities import vulns_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(targets_bp)
    app.register_blueprint(scans_bp)
    app.register_blueprint(vulns_bp)
    app.register_blueprint(remediation_bp)
    app.register_blueprint(reports_bp)
    app.register_blueprint(evidence_bp)
    app.register_blueprint(http_analysis_bp)
    app.register_blueprint(system_health_bp)
    app.register_blueprint(ml_bp)
    app.register_blueprint(settings_bp)

    # Custom error handlers (avoid leaking stack traces or internals)
    @app.errorhandler(403)
    def forbidden(_err):
        return render_template("errors/error.html", code=403, title="Access Denied",
                               message="You do not have permission to access this resource."), 403

    @app.errorhandler(404)
    def not_found(_err):
        return render_template("errors/error.html", code=404, title="Page Not Found",
                               message="The requested resource could not be found."), 404

    @app.errorhandler(413)
    def too_large(_err):
        return render_template("errors/error.html", code=413, title="File Too Large",
                               message="Uploaded payload exceeded the maximum allowed size."), 413

    @app.errorhandler(500)
    def server_error(_err):
        return render_template("errors/error.html", code=500, title="Internal Server Error",
                               message="An unexpected error occurred. Details were logged safely."), 500

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    from app.services.scan_runner import recover_stuck_scans
    recover_stuck_scans(app)

    return app
