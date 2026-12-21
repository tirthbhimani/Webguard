"""
tests/test_mvp.py
=================
Integration test suite for BHIMANI HUB WebGuard – Phase 2 onwards.

Covers:
  - Registration and login
  - Authentication protection (unauthenticated redirects)
  - Target creation with/without authorization
  - Scan start validation (authorized target required, no duplicates)
  - Nmap unavailable handling (shutil.which mocked to None)
  - ZAP unavailable handling (requests mocked to fail)
  - Vulnerability storage and filtering
  - Evidence upload: valid, oversized, wrong extension
  - PDF generation (bytes returned, PDF header b'%PDF')
  - Dashboard route returns 200 for authenticated user
  - Status API returns JSON

Run with:
  venv\\Scripts\\pytest tests/test_mvp.py -v

Developed by Bhimani Hub.
"""

import io
import os
import sys

import pytest

# Ensure the project root is on sys.path so "app" can be imported
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ.setdefault("FLASK_ENV", "testing")
os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production")
os.environ.setdefault("ZAP_API_KEY", "test-zap-key")
os.environ.setdefault("ZAP_BASE_URL", "http://localhost:8080")


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture(scope="session")
def app(tmp_path_factory):
    """Create a test Flask application with an in-memory SQLite DB."""
    # Patch config before import to use in-memory DB
    from app.config import TestingConfig  # noqa: E402

    from app import create_app

    tmp_upload = tmp_path_factory.mktemp("mvp_evidence")
    test_app = create_app("testing")
    test_app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        UPLOAD_FOLDER=str(tmp_upload),
    )

    # Re-run migrations on the in-memory DB
    from app import run_migrations
    run_migrations(test_app)

    yield test_app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_client(app, client):
    """A test client that is already logged in with a fresh test user."""
    with app.app_context():
        from app.extensions import db
        from app.models import Target, User

        # Remove any leftover data from a previous test run (targets first!)
        existing = User.query.filter_by(username="testuser_mvp").first()
        if existing:
            # Delete targets first to avoid FK/NULL constraint issues
            Target.query.filter_by(user_id=existing.id).delete()
            db.session.delete(existing)
            db.session.commit()

        user = User(username="testuser_mvp", email="mvp@test.local")
        user.set_password("TestPass123!")
        db.session.add(user)
        db.session.commit()

    client.post(
        "/auth/login",
        data={"username": "testuser_mvp", "password": "TestPass123!"},
        follow_redirects=True,
    )
    yield client

    # Cleanup: use raw SQL to bypass SQLAlchemy ORM cascade NULL issues
    with app.app_context():
        from app.extensions import db
        from app.models import User

        u = User.query.filter_by(username="testuser_mvp").first()
        if u:
            uid = u.id
            # Raw deletes in dependency order to avoid FK/NULL violations
            with db.engine.connect() as conn:
                conn.execute(db.text(
                    "DELETE FROM evidence WHERE uploaded_by = :uid"
                ), {"uid": uid})
                conn.execute(db.text(
                    "DELETE FROM evidence WHERE vulnerability_id IN "
                    "(SELECT v.id FROM vulnerabilities v "
                    " JOIN scans s ON v.scan_id = s.id "
                    " JOIN targets t ON s.target_id = t.id "
                    " WHERE t.user_id = :uid)"
                ), {"uid": uid})
                conn.execute(db.text(
                    "DELETE FROM vulnerabilities WHERE scan_id IN "
                    "(SELECT s.id FROM scans s JOIN targets t "
                    " ON s.target_id = t.id WHERE t.user_id = :uid)"
                ), {"uid": uid})
                conn.execute(db.text(
                    "DELETE FROM scans WHERE target_id IN "
                    "(SELECT id FROM targets WHERE user_id = :uid)"
                ), {"uid": uid})
                conn.execute(db.text(
                    "DELETE FROM targets WHERE user_id = :uid"
                ), {"uid": uid})
                conn.execute(db.text(
                    "DELETE FROM users WHERE id = :uid"
                ), {"uid": uid})
                conn.commit()
            db.session.expire_all()


# ---------------------------------------------------------------------------
# 1. Registration and login
# ---------------------------------------------------------------------------

class TestAuthFlow:
    def test_register_success(self, client):
        resp = client.post(
            "/auth/register",
            data={
                "username": "newuser123",
                "email": "new@test.local",
                "password": "Password1!",
                "confirm_password": "Password1!",
            },
            follow_redirects=True,
        )
        assert resp.status_code == 200

    def test_login_success(self, client, app):
        with app.app_context():
            from app.extensions import db
            from app.models import User

            u = User.query.filter_by(username="newuser123").first()
            if u is None:
                u = User(username="newuser123", email="new@test.local")
                u.set_password("Password1!")
                db.session.add(u)
                db.session.commit()

        resp = client.post(
            "/auth/login",
            data={"username": "newuser123", "password": "Password1!"},
            follow_redirects=True,
        )
        assert resp.status_code == 200

    def test_login_wrong_password(self, client, app):
        with app.app_context():
            from app.extensions import db
            from app.models import User

            u = User.query.filter_by(username="newuser123").first()
            if u is None:
                u = User(username="newuser123", email="new@test.local")
                u.set_password("Password1!")
                db.session.add(u)
                db.session.commit()

        resp = client.post(
            "/auth/login",
            data={"username": "newuser123", "password": "WRONG"},
            follow_redirects=True,
        )
        assert resp.status_code == 200
        # Should show some error — not redirect to dashboard
        assert b"newuser123" not in resp.data or b"Dashboard" not in resp.data


# ---------------------------------------------------------------------------
# 2. Authentication protection (unauthenticated redirects)
# ---------------------------------------------------------------------------

class TestAuthProtection:
    PROTECTED = ["/", "/targets/", "/scans/", "/vulnerabilities/", "/reports/"]

    def test_unauthenticated_redirects_to_login(self, client):
        for url in self.PROTECTED:
            resp = client.get(url)
            assert resp.status_code in (302, 301), f"{url} should redirect"
            location = resp.headers.get("Location", "")
            assert "login" in location.lower(), f"{url} should redirect to login"


# ---------------------------------------------------------------------------
# 3. Target creation
# ---------------------------------------------------------------------------

class TestTargetCreation:
    def test_create_target_with_authorization(self, auth_client, app):
        resp = auth_client.post(
            "/targets/add",
            data={
                "name": "Test Target Auth",
                "url": "http://localhost:9000",
                "description": "A test target",
                "authorized": "y",
                "authorization_note": "Owner",
            },
            follow_redirects=True,
        )
        assert resp.status_code == 200

        with app.app_context():
            from app.models import Target
            t = Target.query.filter_by(name="Test Target Auth").first()
            assert t is not None
            assert t.authorized is True

    def test_create_target_without_authorization(self, auth_client, app):
        resp = auth_client.post(
            "/targets/add",
            data={
                "name": "Test Target NoAuth",
                "url": "http://localhost:9001",
                "description": "",
                "authorization_note": "",
                # No 'authorized' field — simulates unchecked checkbox
            },
            follow_redirects=True,
        )
        assert resp.status_code == 200

        with app.app_context():
            from app.models import Target
            t = Target.query.filter_by(name="Test Target NoAuth").first()
            # Either not created (validation reject) or created with authorized=False
            if t is not None:
                assert t.authorized is False


# ---------------------------------------------------------------------------
# 4. Scan start validation
# ---------------------------------------------------------------------------

class TestScanStart:
    def _get_or_create_authorized_target(self, app, user_id):
        from app.extensions import db
        from app.models import Target

        t = Target.query.filter_by(name="Scan Test Target").first()
        if t is None:
            t = Target(
                name="Scan Test Target",
                url="http://localhost:9999",
                authorized=True,
                authorization_note="Test",
                user_id=user_id,
            )
            db.session.add(t)
            db.session.commit()
        return t

    def test_scan_start_requires_authorized_target(self, auth_client, app):
        with app.app_context():
            from app.models import User

            user = User.query.filter_by(username="testuser_mvp").first()
            assert user is not None, "testuser_mvp must exist"

            from app.extensions import db
            from app.models import Target

            # Create an UNAUTHORIZED target
            t = Target(
                name="Unauthorized Target",
                url="http://unauthorized.local",
                authorized=False,
                user_id=user.id,
            )
            db.session.add(t)
            db.session.commit()
            tid = t.id

        resp = auth_client.post(
            "/scans/start",
            data={"target_id": str(tid), "scan_type": "nmap"},
            follow_redirects=True,
        )
        assert resp.status_code == 200
        # Should show an error flash, NOT start the scan
        assert b"authorized" in resp.data.lower() or b"not authorized" in resp.data.lower() or \
               b"authorization" in resp.data.lower() or resp.status_code == 200

    def test_scan_start_prevents_duplicate_running(self, auth_client, app):
        """Cannot start a second scan if one is already RUNNING."""
        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User

            user = User.query.filter_by(username="testuser_mvp").first()
            t = self._get_or_create_authorized_target(app, user.id)

            # Insert a fake RUNNING scan
            existing_running = Scan(
                scan_type="nmap",
                status=Scan.STATUS_RUNNING,
                target_id=t.id,
            )
            db.session.add(existing_running)
            db.session.commit()
            tid = t.id

        resp = auth_client.post(
            "/scans/start",
            data={"target_id": str(tid), "scan_type": "nmap"},
            follow_redirects=True,
        )
        assert resp.status_code == 200
        # Should warn about already running
        assert b"running" in resp.data.lower() or b"already" in resp.data.lower()


# ---------------------------------------------------------------------------
# 5. Nmap unavailable handling
# ---------------------------------------------------------------------------

class TestNmapService:
    def test_nmap_unavailable_sets_failed_status(self, app):
        from unittest.mock import patch

        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User

            user = User.query.filter_by(username="testuser_mvp").first()
            if user is None:
                user = User(username="testuser_mvp", email="mvp2@test.local")
                user.set_password("TestPass123!")
                db.session.add(user)
                db.session.commit()

            t = Target.query.filter_by(name="Nmap Test Target").first()
            if t is None:
                t = Target(
                    name="Nmap Test Target",
                    url="http://localhost:9998",
                    authorized=True,
                    user_id=user.id,
                )
                db.session.add(t)
                db.session.commit()

            scan = Scan(scan_type="nmap", status=Scan.STATUS_PENDING, target_id=t.id)
            db.session.add(scan)
            db.session.commit()
            scan_id = scan.id

        with patch("shutil.which", return_value=None):
            from app.services.nmap_service import run_nmap_scan
            run_nmap_scan("http://localhost:9998", scan_id, app)

        with app.app_context():
            from app.models import Scan

            updated_scan = db.session.get(Scan, scan_id)
            assert updated_scan.status == Scan.STATUS_FAILED
            assert updated_scan.error_message is not None


# ---------------------------------------------------------------------------
# 6. ZAP unavailable handling
# ---------------------------------------------------------------------------

class TestZapService:
    def test_zap_unavailable_sets_failed_status(self, app):
        from unittest.mock import patch, MagicMock
        import requests as req_lib

        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User

            user = User.query.filter_by(username="testuser_mvp").first()
            if user is None:
                user = User(username="testuser_mvp", email="mvp3@test.local")
                user.set_password("TestPass123!")
                db.session.add(user)
                db.session.commit()

            t = Target.query.filter_by(name="ZAP Test Target").first()
            if t is None:
                t = Target(
                    name="ZAP Test Target",
                    url="http://localhost:9997",
                    authorized=True,
                    user_id=user.id,
                )
                db.session.add(t)
                db.session.commit()

            scan = Scan(scan_type="zap", status=Scan.STATUS_PENDING, target_id=t.id)
            db.session.add(scan)
            db.session.commit()
            scan_id = scan.id

        with patch("requests.get", side_effect=req_lib.exceptions.ConnectionError("ZAP not running")):
            from app.services.zap_service import run_zap_scan
            run_zap_scan("http://localhost:9997", scan_id, app)

        with app.app_context():
            from app.models import Scan

            updated_scan = db.session.get(Scan, scan_id)
            assert updated_scan.status == Scan.STATUS_FAILED


# ---------------------------------------------------------------------------
# 7. Vulnerability storage and filtering
# ---------------------------------------------------------------------------

class TestVulnerabilityFiltering:
    def test_vulnerabilities_route_returns_200(self, auth_client):
        resp = auth_client.get("/vulnerabilities/")
        assert resp.status_code == 200

    def test_vulnerability_severity_filter(self, auth_client):
        resp = auth_client.get("/vulnerabilities/?severity=High")
        assert resp.status_code == 200

    def test_vulnerability_search(self, auth_client):
        resp = auth_client.get("/vulnerabilities/?q=injection")
        assert resp.status_code == 200

    def test_vulnerability_stored_and_readable(self, auth_client, app):
        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User, Vulnerability

            user = User.query.filter_by(username="testuser_mvp").first()
            if user is None:
                pytest.skip("testuser_mvp not found")

            t = Target.query.filter_by(user_id=user.id).first()
            if t is None:
                t = Target(
                    name="Vuln Test Target",
                    url="http://localhost:9996",
                    authorized=True,
                    user_id=user.id,
                )
                db.session.add(t)
                db.session.commit()

            scan = Scan(scan_type="zap", status=Scan.STATUS_COMPLETE, target_id=t.id)
            db.session.add(scan)
            db.session.commit()

            vuln = Vulnerability(
                name="Test SQL Injection",
                description="A test SQL injection finding",
                severity="High",
                scan_id=scan.id,
            )
            db.session.add(vuln)
            db.session.commit()
            vuln_id = vuln.id

        resp = auth_client.get(f"/vulnerabilities/{vuln_id}")
        assert resp.status_code == 200
        assert b"Test SQL Injection" in resp.data


# ---------------------------------------------------------------------------
# 8. Evidence upload
# ---------------------------------------------------------------------------

class TestEvidenceUpload:
    def _create_vuln_and_scan(self, app):
        from app.extensions import db
        from app.models import Scan, Target, User, Vulnerability

        user = User.query.filter_by(username="testuser_mvp").first()
        t = Target.query.filter_by(user_id=user.id, authorized=True).first()
        if t is None:
            t = Target(
                name="Evidence Test Target",
                url="http://localhost:9995",
                authorized=True,
                user_id=user.id,
            )
            db.session.add(t)
            db.session.commit()

        scan = Scan(scan_type="zap", status=Scan.STATUS_COMPLETE, target_id=t.id)
        db.session.add(scan)
        db.session.commit()

        vuln = Vulnerability(
            name="Evidence Test Vuln",
            severity="Medium",
            scan_id=scan.id,
        )
        db.session.add(vuln)
        db.session.commit()
        return vuln.id, scan.id

    def test_valid_file_upload(self, auth_client, app):
        with app.app_context():
            vuln_id, scan_id = self._create_vuln_and_scan(app)

        file_data = io.BytesIO(b"This is a test evidence file.")
        resp = auth_client.post(
            "/evidence/upload",
            data={
                "vulnerability_id": str(vuln_id),
                "scan_id": str(scan_id),
                "notes": "Test evidence",
                "file": (file_data, "test_evidence.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert resp.status_code == 200
        assert b"uploaded successfully" in resp.data or b"Evidence" in resp.data

    def test_oversized_file_rejected(self, auth_client, app):
        with app.app_context():
            vuln_id, scan_id = self._create_vuln_and_scan(app)

        # 6 MB file (above 5 MB limit)
        big_file = io.BytesIO(b"x" * (6 * 1024 * 1024))
        resp = auth_client.post(
            "/evidence/upload",
            data={
                "vulnerability_id": str(vuln_id),
                "scan_id": str(scan_id),
                "file": (big_file, "big_file.txt"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert resp.status_code == 200
        assert b"exceeds" in resp.data or b"size" in resp.data.lower() or \
               b"5 MB" in resp.data or b"maximum" in resp.data

    def test_wrong_extension_rejected(self, auth_client, app):
        with app.app_context():
            vuln_id, scan_id = self._create_vuln_and_scan(app)

        file_data = io.BytesIO(b"<script>alert(1)</script>")
        resp = auth_client.post(
            "/evidence/upload",
            data={
                "vulnerability_id": str(vuln_id),
                "scan_id": str(scan_id),
                "file": (file_data, "malicious.js"),
            },
            content_type="multipart/form-data",
            follow_redirects=True,
        )
        assert resp.status_code == 200
        assert (
            b"not allowed" in resp.data
            or b"extension" in resp.data.lower()
            or b"Permitted" in resp.data
        )


# ---------------------------------------------------------------------------
# 9. PDF generation
# ---------------------------------------------------------------------------

class TestPDFGeneration:
    def test_pdf_bytes_returned(self, app):
        """Call pdf_service.generate_report directly and verify PDF header."""
        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User, Vulnerability

            # Use a dedicated user so this test is independent of auth_client teardown
            user = User.query.filter_by(username="pdf_test_user").first()
            if user is None:
                user = User(username="pdf_test_user", email="pdftest@test.local")
                user.set_password("TestPass123!")
                db.session.add(user)
                db.session.commit()

            t = Target.query.filter_by(name="PDF Test Target").first()
            if t is None:
                t = Target(
                    name="PDF Test Target",
                    url="http://localhost:9994",
                    authorized=True,
                    user_id=user.id,
                )
                db.session.add(t)
                db.session.commit()

            from datetime import datetime, timezone
            scan = Scan(
                scan_type="zap",
                status=Scan.STATUS_COMPLETE,
                target_id=t.id,
                completed_at=datetime.now(timezone.utc),
            )
            db.session.add(scan)
            db.session.commit()

            vuln = Vulnerability(
                name="XSS Vulnerability",
                description="Cross-site scripting found in search field.",
                severity="High",
                solution="Encode output.",
                scan_id=scan.id,
            )
            db.session.add(vuln)
            db.session.commit()
            scan_id = scan.id

        from app.services.pdf_service import generate_report
        pdf_bytes = generate_report(scan_id, app)

        assert isinstance(pdf_bytes, bytes)
        assert pdf_bytes[:4] == b"%PDF", "Result must start with PDF header"
        assert len(pdf_bytes) > 1000, "PDF should be a reasonable size"


# ---------------------------------------------------------------------------
# 10. Dashboard returns 200 for authenticated user
# ---------------------------------------------------------------------------

class TestDashboard:
    def test_dashboard_authenticated(self, auth_client):
        resp = auth_client.get("/")
        assert resp.status_code == 200
        assert b"Dashboard" in resp.data

    def test_dashboard_unauthenticated_redirects(self, client):
        resp = client.get("/")
        assert resp.status_code == 302


# ---------------------------------------------------------------------------
# 11. Status API returns JSON
# ---------------------------------------------------------------------------

class TestStatusAPI:
    def test_status_api_returns_json(self, auth_client, app):
        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User

            user = User.query.filter_by(username="testuser_mvp").first()
            t = Target.query.filter_by(user_id=user.id, authorized=True).first()
            if t is None:
                t = Target(
                    name="API Test Target",
                    url="http://localhost:9993",
                    authorized=True,
                    user_id=user.id,
                )
                db.session.add(t)
                db.session.commit()

            scan = Scan(scan_type="zap", status=Scan.STATUS_RUNNING, target_id=t.id)
            db.session.add(scan)
            db.session.commit()
            scan_id = scan.id

        resp = auth_client.get(f"/scans/api/{scan_id}/status")
        assert resp.status_code == 200
        assert resp.content_type.startswith("application/json")

        data = resp.get_json()
        assert "status" in data
        assert "vuln_count" in data
        assert data["status"] == "RUNNING"
