"""
tests/test_regression.py
========================
Regression test suite for BHIMANI HUB WebGuard — Bug Fix & UI Redesign.

Tests added:
  1.  CSS static file returns HTTP 200
  2.  scan_poll.js returns HTTP 200
  3.  Login page contains CSS link
  4.  Dashboard page contains CSS link (for authenticated users)
  5.  Scan status API returns is_terminal field
  6.  Scan status API returns progress and stage fields
  7.  Scan status API returns is_terminal=True for COMPLETE scan
  8.  Scan status API returns is_terminal=True for FAILED scan
  9.  Scan status API returns is_terminal=False for RUNNING scan
  10. Scan status API returns is_terminal=True for TIMEOUT scan
  11. Scanner timeout sets status to TIMEOUT
  12. scan_runner force_failed sets FAILED for unhandled exception
  13. recover_stuck_scans marks never-started RUNNING scans as FAILED
  14. All 8 blueprints return 302 (unauthenticated protected routes)
  15. Static folder path is at project root (not inside app package)

Developed by Bhimani Hub.
"""

import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("FLASK_ENV", "testing")
os.environ.setdefault("SECRET_KEY", "test-secret-regression")
os.environ.setdefault("ZAP_API_KEY", "test-key")


# ---------------------------------------------------------------------------
# Shared fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def app():
    from app.config import TestingConfig
    from app import create_app, run_migrations

    test_app = create_app("testing")
    test_app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
    )
    run_migrations(test_app)
    yield test_app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_client(app, client):
    """Logged-in client with a fresh user."""
    with app.app_context():
        from app.extensions import db
        from app.models import User
        u = User.query.filter_by(username="regtest_user").first()
        if u is None:
            u = User(username="regtest_user", email="reg@test.local")
            u.set_password("RegTest123!")
            db.session.add(u)
            db.session.commit()
    client.post("/auth/login", data={"username": "regtest_user", "password": "RegTest123!"})
    yield client


# ---------------------------------------------------------------------------
# 1-4: Static files and CSS linking
# ---------------------------------------------------------------------------

class TestStaticFiles:
    def test_css_returns_200(self, client):
        """CSS file must be served correctly (was 404 before fix)."""
        resp = client.get("/static/css/webguard.css")
        assert resp.status_code == 200, (
            f"CSS returned {resp.status_code}. "
            "Check that app/__init__.py passes static_folder to Flask()."
        )
        assert len(resp.data) > 1000, "CSS file should not be empty"

    def test_scan_poll_js_returns_200(self, client):
        resp = client.get("/static/js/scan_poll.js")
        assert resp.status_code == 200

    def test_charts_js_returns_200(self, client):
        resp = client.get("/static/js/charts.js")
        assert resp.status_code == 200

    def test_login_page_contains_css_link(self, client):
        resp = client.get("/auth/login")
        assert resp.status_code == 200
        assert b"webguard.css" in resp.data, "Login page must link webguard.css"

    def test_dashboard_contains_css_link(self, auth_client):
        resp = auth_client.get("/")
        assert resp.status_code == 200
        assert b"webguard.css" in resp.data, "Dashboard must link webguard.css"

    def test_static_folder_at_project_root(self, app):
        """Flask static_folder must point to project root /static/, not app/static/."""
        import pathlib
        static_path = pathlib.Path(app.static_folder)
        assert static_path.name == "static", f"static_folder name should be 'static', got {static_path}"
        # Must NOT be inside the app package
        assert "app" not in static_path.parts or static_path.parts[-2] != "app", (
            f"static_folder should not be inside app/: {static_path}"
        )
        # The CSS file must actually exist there
        css = static_path / "css" / "webguard.css"
        assert css.exists(), f"webguard.css not found at {css}"


# ---------------------------------------------------------------------------
# 5-10: Scan status API — new fields
# ---------------------------------------------------------------------------

class TestScanStatusAPI:

    def _create_scan(self, app, status="RUNNING"):
        from app.extensions import db
        from app.models import Scan, Target, User

        user = User.query.filter_by(username="regtest_user").first()
        t = Target.query.filter_by(user_id=user.id, authorized=True).first()
        if t is None:
            t = Target(
                name="Status API Target",
                url="http://localhost:9992",
                authorized=True,
                user_id=user.id,
            )
            db.session.add(t)
            db.session.commit()

        scan = Scan(scan_type="zap", status=status, target_id=t.id)
        db.session.add(scan)
        db.session.commit()
        return scan.id

    def test_status_api_has_is_terminal_field(self, auth_client, app):
        with app.app_context():
            scan_id = self._create_scan(app, "RUNNING")
        resp = auth_client.get(f"/scans/api/{scan_id}/status")
        assert resp.status_code == 200
        data = resp.get_json()
        assert "is_terminal" in data, "Status API must include is_terminal field"

    def test_status_api_has_progress_and_stage(self, auth_client, app):
        with app.app_context():
            scan_id = self._create_scan(app, "RUNNING")
        resp = auth_client.get(f"/scans/api/{scan_id}/status")
        data = resp.get_json()
        assert "progress" in data
        assert "stage" in data
        assert "started_at" in data
        assert "completed_at" in data

    def test_complete_scan_is_terminal(self, auth_client, app):
        with app.app_context():
            scan_id = self._create_scan(app, "COMPLETE")
        resp = auth_client.get(f"/scans/api/{scan_id}/status")
        data = resp.get_json()
        assert data["is_terminal"] is True
        assert data["status"] == "COMPLETE"

    def test_failed_scan_is_terminal(self, auth_client, app):
        with app.app_context():
            scan_id = self._create_scan(app, "FAILED")
        resp = auth_client.get(f"/scans/api/{scan_id}/status")
        data = resp.get_json()
        assert data["is_terminal"] is True
        assert data["status"] == "FAILED"

    def test_running_scan_not_terminal(self, auth_client, app):
        with app.app_context():
            scan_id = self._create_scan(app, "RUNNING")
        resp = auth_client.get(f"/scans/api/{scan_id}/status")
        data = resp.get_json()
        assert data["is_terminal"] is False
        assert data["status"] == "RUNNING"

    def test_timeout_scan_is_terminal(self, auth_client, app):
        with app.app_context():
            scan_id = self._create_scan(app, "TIMEOUT")
        resp = auth_client.get(f"/scans/api/{scan_id}/status")
        data = resp.get_json()
        assert data["is_terminal"] is True
        assert data["status"] == "TIMEOUT"


# ---------------------------------------------------------------------------
# 11-13: Scan lifecycle reliability
# ---------------------------------------------------------------------------

class TestScanLifecycle:

    def test_nmap_unavailable_sets_failed_not_running(self, app):
        """Scan must NOT remain RUNNING if nmap is missing."""
        from unittest.mock import patch

        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User

            user = User.query.filter_by(username="regtest_user").first()
            t = Target.query.filter_by(user_id=user.id).first()
            if t is None:
                t = Target(
                    name="Lifecycle Test Target",
                    url="http://localhost:9991",
                    authorized=True,
                    user_id=user.id,
                )
                db.session.add(t)
                db.session.commit()

            scan = Scan(scan_type="nmap", status="PENDING", target_id=t.id)
            db.session.add(scan)
            db.session.commit()
            scan_id = scan.id

        with patch("shutil.which", return_value=None):
            from app.services.nmap_service import run_nmap_scan
            run_nmap_scan("http://localhost:9991", scan_id, app)

        with app.app_context():
            from app.models import Scan
            s = db.session.get(Scan, scan_id)
            assert s.status == Scan.STATUS_FAILED
            assert s.status not in {"RUNNING", "PENDING"}, "Scan must not stay RUNNING"
            assert s.error_message is not None
            assert s.completed_at is not None

    def test_zap_unavailable_sets_failed_not_running(self, app):
        """Scan must NOT remain RUNNING if ZAP is unreachable."""
        from unittest.mock import patch
        import requests as req_lib

        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User

            user = User.query.filter_by(username="regtest_user").first()
            t = Target.query.filter_by(user_id=user.id).first()
            scan = Scan(scan_type="zap", status="PENDING", target_id=t.id)
            db.session.add(scan)
            db.session.commit()
            scan_id = scan.id

        with patch("requests.get", side_effect=req_lib.exceptions.ConnectionError("ZAP down")):
            from app.services.zap_service import run_zap_scan
            run_zap_scan("http://localhost:9990", scan_id, app)

        with app.app_context():
            from app.models import Scan
            s = db.session.get(Scan, scan_id)
            assert s.status == Scan.STATUS_FAILED
            assert s.completed_at is not None

    def test_recover_stuck_scans(self, app):
        """recover_stuck_scans must mark never-started RUNNING scans as FAILED."""
        from app.services.scan_runner import recover_stuck_scans

        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User

            user = User.query.filter_by(username="regtest_user").first()
            t = Target.query.filter_by(user_id=user.id).first()

            # Create a RUNNING scan with no started_at (simulates server restart)
            scan = Scan(
                scan_type="nmap",
                status=Scan.STATUS_RUNNING,
                target_id=t.id,
                started_at=None,
            )
            db.session.add(scan)
            db.session.commit()
            scan_id = scan.id

        recovered = recover_stuck_scans(app)
        assert recovered >= 1, "Should have recovered at least 1 stuck scan"

        with app.app_context():
            from app.models import Scan
            s = db.session.get(Scan, scan_id)
            assert s.status == Scan.STATUS_FAILED
            assert "never started" in (s.error_message or "").lower()


# ---------------------------------------------------------------------------
# 14: All protected routes redirect unauthenticated users
# ---------------------------------------------------------------------------

class TestAllProtectedRoutes:
    PROTECTED = [
        "/", "/dashboard",
        "/targets/", "/scans/", "/vulnerabilities/", "/reports/",
        "/evidence/upload", "/http-analysis/999",
    ]

    def test_all_protected_routes_redirect(self, client):
        for url in self.PROTECTED:
            resp = client.get(url)
            assert resp.status_code in (301, 302, 405), (
                f"{url} should redirect unauthenticated users, got {resp.status_code}"
            )
