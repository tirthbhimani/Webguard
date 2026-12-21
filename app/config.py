"""
app/config.py
=============
Application configuration.

All sensitive values (secret keys, API keys) are read from environment
variables.  The .env file is loaded automatically by python-dotenv
before this module is used.

Developed by Bhimani Hub.
"""

import os
from urllib.parse import urlparse


def is_localhost_url(url: str) -> bool:
    """Return True only if URL uses http/https and targets localhost/loopback."""
    if not url or not isinstance(url, str):
        return False
    try:
        parsed = urlparse(url.strip())
    except Exception:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    host = (parsed.hostname or "").lower()
    return host in ("localhost", "127.0.0.1", "::1")


class Config:
    """Base configuration shared by all environments."""

    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-fallback-change-in-production"

    BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    SQLALCHEMY_DATABASE_URI = (
        os.environ.get("DATABASE_URL")
        or f"sqlite:///{os.path.join(BASE_DIR, 'instance', 'webguard.db')}"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # CSRF protection
    WTF_CSRF_ENABLED = True

    # Secure session and remember-me cookies
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "0") == "1"

    # Hard request body cap (10 MB) above 5 MB evidence limit so app-level
    # validation returns a clear flash message for moderately oversized uploads
    # while still blocking huge payloads at the WSGI layer with HTTP 413.
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024

    # OWASP ZAP settings — restricted to localhost by validation
    ZAP_API_KEY = os.environ.get("ZAP_API_KEY", "")
    ZAP_BASE_URL = os.environ.get("ZAP_BASE_URL", "http://localhost:8080")

    # Active scanning disabled by default for safety
    ENABLE_ACTIVE_SCAN = False


class DevelopmentConfig(Config):
    """Settings for local development."""

    DEBUG = True


class ProductionConfig(Config):
    """Settings for production deployment."""

    DEBUG = False
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "1") == "1"
    REMEMBER_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", "1") == "1"


class TestingConfig(Config):
    """Settings for automated tests using an in-memory SQLite DB."""

    TESTING = True
    DEBUG = True
    WTF_CSRF_ENABLED = False
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_SECURE = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"


CONFIG_MAP = {
    "development": DevelopmentConfig,
    "production": ProductionConfig,
    "testing": TestingConfig,
}
