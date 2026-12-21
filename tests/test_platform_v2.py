"""
tests/test_platform_v2.py
=========================
Verification suite for all security fixes and newly built WebGuard modules.

Uses isolated temporary directories and in-memory SQLite — NEVER modifies
instance/webguard.db or instance/evidence/.

Developed by Bhimani Hub.
"""

import io
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


@pytest.fixture(scope="module")
def app(tmp_path_factory):
    from app import create_app

    tmp_ev = tmp_path_factory.mktemp("evidence_v2")
    test_app = create_app("testing")
    test_app.config.update(
        TESTING=True,
        WTF_CSRF_ENABLED=False,
        SQLALCHEMY_DATABASE_URI="sqlite:///:memory:",
        UPLOAD_FOLDER=str(tmp_ev),
        ZAP_API_KEY="SUPER-SECRET-ZAP-KEY-DO-NOT-LEAK",
        ZAP_BASE_URL="http://localhost:8080",
    )
    from app import run_migrations
    run_migrations(test_app)
    yield test_app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def user_a_client(app):
    with app.app_context():
        from app.extensions import db
        from app.models import User

        u = User.query.filter_by(username="alice_v2").first()
        if u is None:
            u = User(username="alice_v2", email="alice_v2@test.local")
            u.set_password("AlicePass123!")
            db.session.add(u)
            db.session.commit()
    c = app.test_client()
    c.post("/auth/login", data={"username": "alice_v2", "password": "AlicePass123!"})
    return c


class TestSecurityFixes:
    def test_scan_poll_js_no_innerhtml(self):
        js = Path("static/js/scan_poll.js").read_text(encoding="utf-8")
        assert ".innerHTML" not in js, "scan_poll.js must not use innerHTML (DOM XSS)"

    def test_open_redirect_blocked(self):
        from app.routes.auth import is_safe_redirect_target

        assert is_safe_redirect_target("/dashboard") is True
        assert is_safe_redirect_target("/scans/1") is True
        assert is_safe_redirect_target("//evil.com") is False
        assert is_safe_redirect_target("https://evil.com") is False
        assert is_safe_redirect_target("/\\evil.com") is False
        assert is_safe_redirect_target("") is False

    def test_invalid_email_rejected_on_register(self, client):
        resp = client.post(
            "/auth/register",
            data={"username": "bademailu", "email": "not-an-email", "password": "Password123!"},
        )
        assert resp.status_code == 200
        assert b"valid email" in resp.data.lower()

    def test_production_refuses_fallback_secret(self, monkeypatch):
        from app import create_app

        monkeypatch.setenv("SECRET_KEY", "dev-fallback-change-in-production")
        with pytest.raises(RuntimeError):
            create_app("production")

    def test_security_headers_present(self, client):
        resp = client.get("/auth/login")
        assert resp.headers.get("X-Content-Type-Options") == "nosniff"
        assert resp.headers.get("X-Frame-Options") == "DENY"
        assert "Referrer-Policy" in resp.headers

    def test_zap_blocks_external_url(self):
        from app.services.zap_service import detect_zap

        res = detect_zap("https://example.com:8080", "secret")
        assert res["available"] is False
        assert res["status"] == "Error"
        assert "localhost" in res["error"].lower()

    def test_evidence_magic_byte_and_traversal_defense(self, app):
        from app.services.evidence_service import _assert_within_dir, save_evidence
        from werkzeug.datastructures import FileStorage

        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User, Vulnerability

            u = User.query.filter_by(username="ev_sec_user").first()
            if u is None:
                u = User(username="ev_sec_user", email="evsec@test.local")
                u.set_password("StrongPass123!")
                db.session.add(u)
                db.session.commit()
            t = Target(name="SecTarget", url="http://localhost:3000", authorized=True, user_id=u.id)
            db.session.add(t)
            db.session.commit()
            s = Scan(scan_type="zap", status="COMPLETE", target_id=t.id)
            db.session.add(s)
            db.session.commit()
            v = Vulnerability(name="SecVuln", severity="Low", scan_id=s.id)
            db.session.add(v)
            db.session.commit()

            fake_png = FileStorage(stream=io.BytesIO(b"not a real png"), filename="fake.png")
            with pytest.raises(ValueError, match="signature"):
                save_evidence(fake_png, v.id, s.id, "", u.id, app)

            real_png = FileStorage(
                stream=io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"0" * 16),
                filename="real.png",
            )
            ev = save_evidence(real_png, v.id, s.id, "ok", u.id, app)
            assert ev.file_type == "png"

            base = Path(app.config["UPLOAD_FOLDER"]).resolve()
            with pytest.raises(ValueError, match="traversal"):
                _assert_within_dir(base / ".." / "webguard.db", base)


class TestSystemHealth:
    def test_health_page_and_no_secret_leak(self, user_a_client):
        resp = user_a_client.get("/system-health/")
        assert resp.status_code == 200
        assert b"System Health Center" in resp.data
        assert b"SUPER-SECRET-ZAP-KEY-DO-NOT-LEAK" not in resp.data

        api = user_a_client.get("/system-health/api/status")
        assert api.status_code == 200
        data = api.get_json()
        assert "python" in data and "nmap" in data and "zap" in data
        assert "SUPER-SECRET-ZAP-KEY-DO-NOT-LEAK" not in json.dumps(data)

    def test_health_test_endpoints(self, user_a_client):
        r1 = user_a_client.post("/system-health/api/test-nmap")
        assert r1.status_code == 200
        assert "status" in r1.get_json()
        r2 = user_a_client.post("/system-health/api/test-zap")
        assert r2.status_code == 200
        assert "api_status" in r2.get_json()


class TestRemediationAndTracking:
    def test_remediation_center_pages(self, user_a_client):
        resp = user_a_client.get("/remediation/")
        assert resp.status_code == 200
        assert b"SQL Injection" in resp.data
        assert b"Cross-Site Scripting" in resp.data

        detail = user_a_client.get("/remediation/sql-injection")
        assert detail.status_code == 200
        assert b"parameterized" in detail.data.lower()

    def test_retest_required_before_closing(self, app, user_a_client):
        with app.app_context():
            from app.extensions import db
            from app.models import RemediationHistory, Scan, Target, User, Vulnerability

            u = User.query.filter_by(username="alice_v2").first()
            t = Target(name="RemTarget", url="http://localhost:3000", authorized=True, user_id=u.id)
            db.session.add(t)
            db.session.commit()
            s1 = Scan(scan_type="zap", status="COMPLETE", target_id=t.id)
            db.session.add(s1)
            db.session.commit()
            v = Vulnerability(
                name="SQL Injection Test", severity="Critical",
                scanner_source="zap", category="SQL Injection", scan_id=s1.id,
            )
            db.session.add(v)
            db.session.commit()
            vid = v.id

        # Attempting Closed without retest must be blocked
        r_block = user_a_client.post(
            f"/vulnerabilities/{vid}/status",
            data={"status": "Closed", "remediation_notes": "fixed maybe"},
            follow_redirects=True,
        )
        assert b"retest" in r_block.data.lower()
        with app.app_context():
            from app.extensions import db
            from app.models import Vulnerability
            assert db.session.get(Vulnerability, vid).status == "Open"

        # Recording retest allows Retested -> Closed and writes history
        r_ok = user_a_client.post(
            f"/vulnerabilities/{vid}/status",
            data={
                "status": "Closed",
                "retest_result": "Fixed & Verified",
                "remediation_notes": "Parameterized query verified.",
            },
            follow_redirects=True,
        )
        assert r_ok.status_code == 200
        with app.app_context():
            from app.extensions import db
            from app.models import RemediationHistory, Vulnerability
            vv = db.session.get(Vulnerability, vid)
            assert vv.status == "Closed"
            assert vv.retest_result == "Fixed & Verified"
            assert RemediationHistory.query.filter_by(vulnerability_id=vid).count() == 1


class TestScanWorkflowAndCompare:
    def test_full_scan_does_not_hide_nmap_failure(self, app):
        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User

            u = User.query.filter_by(username="alice_v2").first()
            t = Target(name="FullScanT", url="http://localhost:8085", authorized=True, user_id=u.id)
            db.session.add(t)
            db.session.commit()
            s = Scan(scan_type="full", status="PENDING", target_id=t.id)
            db.session.add(s)
            db.session.commit()
            sid = s.id

        with patch("app.services.nmap_service.run_nmap_scan", return_value={"ok": False, "status": "FAILED", "findings": 0, "error": "nmap missing"}), \
             patch("app.services.zap_service.run_zap_scan", return_value={"ok": True, "status": "COMPLETE", "findings": 0, "error": None}):
            from app.services.scan_runner import _dispatch
            _dispatch(sid, app)

        with app.app_context():
            from app.extensions import db
            from app.models import Scan
            sc = db.session.get(Scan, sid)
            assert sc.status == "FAILED"
            assert "nmap" in (sc.error_message or "").lower()
            summary = json.loads(sc.scanner_summary)
            assert summary["nmap"]["ok"] is False
            assert summary["zap"]["ok"] is True

    def test_scan_compare_and_cancel_and_protect_target(self, app, user_a_client):
        with app.app_context():
            from app.extensions import db
            from app.models import Scan, Target, User, Vulnerability

            u = User.query.filter_by(username="alice_v2").first()
            t = Target(name="CmpTarget", url="http://localhost:3001", authorized=True, user_id=u.id)
            db.session.add(t)
            db.session.commit()
            tid = t.id
            s_old = Scan(scan_type="zap", status="COMPLETE", target_id=tid)
            s_new = Scan(scan_type="zap", status="COMPLETE", target_id=tid)
            s_run = Scan(scan_type="zap", status="RUNNING", target_id=tid)
            db.session.add_all([s_old, s_new, s_run])
            db.session.commit()
            old_id, new_id, run_id = s_old.id, s_new.id, s_run.id

            db.session.add_all([
                Vulnerability(name="Header Missing", severity="Low", affected_url="/", scan_id=old_id),
                Vulnerability(name="Old Bug", severity="Medium", affected_url="/old", scan_id=old_id),
                Vulnerability(name="Header Missing", severity="Medium", affected_url="/", scan_id=new_id),
                Vulnerability(name="New Bug", severity="High", affected_url="/new", scan_id=new_id),
            ])
            db.session.commit()

        # Compare
        resp = user_a_client.get(f"/scans/compare?old_id={old_id}&new_id={new_id}")
        assert resp.status_code == 200
        assert b"New Bug" in resp.data and b"Old Bug" in resp.data and b"Severity Changes" in resp.data

        # Cancel running scan
        rc = user_a_client.post(f"/scans/{run_id}/cancel", follow_redirects=True)
        assert b"cancelled" in rc.data.lower()

        # Target with scans is protected from deletion
        rd = user_a_client.post(f"/targets/{tid}/delete", follow_redirects=True)
        assert b"historical scan" in rd.data.lower()
        with app.app_context():
            from app.extensions import db
            from app.models import Target
            assert db.session.get(Target, tid) is not None


class TestMLAndDatasetAndUI:
    def test_ml_small_dataset_and_reference_csv(self, user_a_client):
        from app.services.ml_service import cluster_texts, load_reference_dataset

        small = cluster_texts(["one", "two"])
        assert small["ok"] is False
        assert "3" in small["reason"]

        ds = load_reference_dataset()
        assert ds["exists"] is True
        assert ds["count"] >= 20
        assert ds["clustering"]["ok"] is True

        resp = user_a_client.get("/ml-insights/")
        assert resp.status_code == 200
        assert b"curated_reference_taxonomy" in resp.data

    def test_evidence_settings_and_mobile_toggle(self, user_a_client):
        ev = user_a_client.get("/evidence/")
        assert ev.status_code == 200
        st = user_a_client.get("/settings/")
        assert st.status_code == 200
        assert b"SUPER-SECRET-ZAP-KEY-DO-NOT-LEAK" not in st.data
        assert b"sidebarToggle" in st.data
        assert b"Remediation Center" in st.data
