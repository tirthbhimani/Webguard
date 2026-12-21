"""
app/models.py
=============
Database table definitions using SQLAlchemy ORM.

Tables:
  User               – people who log in to the platform
  Target             – websites/systems the user has declared authorized to test
  Scan               – a single scan run against one target
  Vulnerability      – a security finding produced by a scan
  RemediationHistory – audit log of status changes and retest verifications
  Evidence           – file attachments linked to vulnerabilities
  ScanComparison     – diff between two scans on the same target

Developed by Bhimani Hub.
"""

from datetime import datetime, timezone

from flask_login import UserMixin
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db


# ===========================================================================
# USER
# ===========================================================================
class User(UserMixin, db.Model):
    """Represents a registered user of the platform."""

    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(64), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(256), nullable=False)
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    is_admin = db.Column(db.Boolean, default=False)

    targets = db.relationship("Target", backref="owner", lazy="dynamic")

    def set_password(self, plain_password: str) -> None:
        """Hash and store the password using Werkzeug's default secure hash."""
        self.password_hash = generate_password_hash(plain_password)

    def check_password(self, plain_password: str) -> bool:
        """Return True if the plain password matches the stored hash."""
        return check_password_hash(self.password_hash, plain_password)

    def __repr__(self) -> str:
        return f"<User {self.username}>"


# ===========================================================================
# TARGET
# ===========================================================================
class Target(db.Model):
    """A website or system the user is explicitly authorized to test."""

    __tablename__ = "targets"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(128), nullable=False)
    url = db.Column(db.String(512), nullable=False)
    description = db.Column(db.Text, default="")
    authorized = db.Column(db.Boolean, nullable=False, default=False)
    authorization_note = db.Column(db.String(256), default="")
    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = db.Column(
        db.DateTime,
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )

    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    # Intentionally NO delete-orphan cascade so historical scan records are
    # never silently wiped when managing targets.
    scans = db.relationship("Scan", backref="target", lazy="dynamic")

    def __repr__(self) -> str:
        return f"<Target {self.name} ({self.url})>"


# ===========================================================================
# SCAN
# ===========================================================================
class Scan(db.Model):
    """Represents a single scan run against a Target."""

    __tablename__ = "scans"

    STATUS_PENDING = "PENDING"
    STATUS_RUNNING = "RUNNING"
    STATUS_COMPLETE = "COMPLETE"
    STATUS_FAILED = "FAILED"
    STATUS_TIMEOUT = "TIMEOUT"
    STATUS_CANCELLED = "CANCELLED"

    TERMINAL_STATUSES = {"COMPLETE", "FAILED", "TIMEOUT", "CANCELLED"}

    TYPE_NMAP = "nmap"
    TYPE_ZAP = "zap"
    TYPE_FULL = "full"

    id = db.Column(db.Integer, primary_key=True)
    scan_type = db.Column(db.String(16), nullable=False, default=TYPE_ZAP)
    status = db.Column(db.String(16), nullable=False, default=STATUS_PENDING)

    created_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    started_at = db.Column(db.DateTime, nullable=True)
    completed_at = db.Column(db.DateTime, nullable=True)
    cancelled_at = db.Column(db.DateTime, nullable=True)

    error_message = db.Column(db.Text, nullable=True)
    raw_output = db.Column(db.Text, nullable=True)
    scan_stage = db.Column(db.String(64), nullable=True)
    scan_progress = db.Column(db.Integer, nullable=True)

    # Per-scan authorization confirmation & per-scanner outcome summary (JSON)
    authorization_confirmed = db.Column(db.Boolean, default=False)
    scanner_summary = db.Column(db.Text, nullable=True)

    target_id = db.Column(db.Integer, db.ForeignKey("targets.id"), nullable=False)

    vulnerabilities = db.relationship(
        "Vulnerability", backref="scan", lazy="dynamic", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Scan #{self.id} {self.scan_type} [{self.status}]>"


# ===========================================================================
# VULNERABILITY
# ===========================================================================
class Vulnerability(db.Model):
    """A single security finding produced by a scan."""

    __tablename__ = "vulnerabilities"

    # Severity levels
    SEVERITY_CRITICAL = "Critical"
    SEVERITY_HIGH = "High"
    SEVERITY_MEDIUM = "Medium"
    SEVERITY_LOW = "Low"
    SEVERITY_INFO = "Informational"

    ALL_SEVERITIES = [
        SEVERITY_CRITICAL,
        SEVERITY_HIGH,
        SEVERITY_MEDIUM,
        SEVERITY_LOW,
        SEVERITY_INFO,
    ]

    SEVERITY_RANK = {
        SEVERITY_CRITICAL: 1,
        SEVERITY_HIGH: 2,
        SEVERITY_MEDIUM: 3,
        SEVERITY_LOW: 4,
        SEVERITY_INFO: 5,
    }

    # Remediation workflow statuses
    STATUS_OPEN = "Open"
    STATUS_IN_PROGRESS = "In Progress"
    STATUS_FIXED = "Fixed"
    STATUS_RETESTED = "Retested"
    STATUS_CLOSED = "Closed"
    STATUS_FALSE_POSITIVE = "False Positive"
    STATUS_ACCEPTED = "Accepted Risk"
    # Legacy alias kept for backwards compatibility with older code/records
    STATUS_RESOLVED = "Resolved"

    ALL_STATUSES = [
        STATUS_OPEN,
        STATUS_IN_PROGRESS,
        STATUS_FIXED,
        STATUS_RETESTED,
        STATUS_CLOSED,
        STATUS_FALSE_POSITIVE,
        STATUS_ACCEPTED,
    ]

    # Statuses that require a recorded retest verification before transition
    VERIFICATION_REQUIRED_STATUSES = {STATUS_RETESTED, STATUS_CLOSED}

    # Finding classifications (distinguish confirmed vs potential vs info)
    CLASS_CONFIRMED = "Confirmed"
    CLASS_POTENTIAL = "Potential"
    CLASS_INFO = "Informational"
    CLASS_FALSE_POSITIVE = "False Positive"

    ALL_CLASSIFICATIONS = [
        CLASS_CONFIRMED,
        CLASS_POTENTIAL,
        CLASS_INFO,
        CLASS_FALSE_POSITIVE,
    ]

    # Retest result values
    RETEST_FIXED_VERIFIED = "Fixed & Verified"
    RETEST_STILL_VULNERABLE = "Still Vulnerable"
    RETEST_INCONCLUSIVE = "Inconclusive"
    RETEST_OPTIONS = [
        RETEST_FIXED_VERIFIED,
        RETEST_STILL_VULNERABLE,
        RETEST_INCONCLUSIVE,
    ]

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(256), nullable=False)
    description = db.Column(db.Text, default="")
    affected_url = db.Column(db.String(1024), default="")
    severity = db.Column(db.String(32), nullable=False, default=SEVERITY_INFO)

    # Vulnerability intelligence fields
    scanner_source = db.Column(db.String(32), nullable=True)       # nmap | zap | manual
    category = db.Column(db.String(64), nullable=True)
    owasp_category = db.Column(db.String(64), nullable=True)
    http_method = db.Column(db.String(16), nullable=True)
    parameter = db.Column(db.String(128), nullable=True)
    finding_classification = db.Column(db.String(32), nullable=True, default=CLASS_POTENTIAL)
    potential_impact = db.Column(db.Text, nullable=True)
    verification_steps = db.Column(db.Text, nullable=True)

    # ML clustering metadata (unsupervised grouping only)
    ml_priority = db.Column(db.String(32), nullable=True)
    ml_cluster = db.Column(db.Integer, nullable=True)
    ml_cluster_label = db.Column(db.String(128), nullable=True)

    # HTTP data & scanner references
    request_data = db.Column(db.Text, nullable=True)
    response_data = db.Column(db.Text, nullable=True)
    plugin_id = db.Column(db.String(32), nullable=True)
    confidence = db.Column(db.String(32), default="")
    solution = db.Column(db.Text, default="")
    references = db.Column(db.Text, default="")
    cwe_id = db.Column(db.String(32), default="")

    # Remediation tracking & retest fields
    status = db.Column(db.String(32), nullable=False, default=STATUS_OPEN)
    remediation_notes = db.Column(db.Text, nullable=True)
    remediation_updated_at = db.Column(db.DateTime, nullable=True)
    retest_result = db.Column(db.String(32), nullable=True)
    retest_date = db.Column(db.DateTime, nullable=True)
    retest_notes = db.Column(db.Text, nullable=True)
    retested_scan_id = db.Column(db.Integer, nullable=True)

    found_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False)

    evidence_files = db.relationship(
        "Evidence", backref="vulnerability", lazy="dynamic", cascade="all, delete-orphan"
    )
    remediation_history = db.relationship(
        "RemediationHistory",
        backref="vulnerability",
        lazy="dynamic",
        cascade="all, delete-orphan",
        order_by="RemediationHistory.changed_at.desc()",
    )

    def __repr__(self) -> str:
        return f"<Vulnerability {self.name} [{self.severity}]>"


# ===========================================================================
# REMEDIATION HISTORY
# ===========================================================================
class RemediationHistory(db.Model):
    """Audit trail of remediation status updates and retest verifications."""

    __tablename__ = "remediation_history"

    id = db.Column(db.Integer, primary_key=True)
    vulnerability_id = db.Column(
        db.Integer, db.ForeignKey("vulnerabilities.id"), nullable=False
    )
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    old_status = db.Column(db.String(32), nullable=False)
    new_status = db.Column(db.String(32), nullable=False)
    notes = db.Column(db.Text, default="")
    retest_result = db.Column(db.String(32), nullable=True)
    retest_scan_id = db.Column(db.Integer, nullable=True)
    changed_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    changed_by = db.relationship("User", foreign_keys=[user_id])

    def __repr__(self) -> str:
        return f"<RemediationHistory vuln={self.vulnerability_id} {self.old_status}->{self.new_status}>"


# ===========================================================================
# EVIDENCE
# ===========================================================================
class Evidence(db.Model):
    """File evidence attached to a vulnerability finding."""

    __tablename__ = "evidence"

    id = db.Column(db.Integer, primary_key=True)
    filename = db.Column(db.String(256), nullable=False)
    original_filename = db.Column(db.String(256), nullable=False)
    file_type = db.Column(db.String(32), nullable=False)
    file_size = db.Column(db.Integer, nullable=False)
    upload_path = db.Column(db.String(512), nullable=False)
    notes = db.Column(db.Text, nullable=True)
    vulnerability_id = db.Column(
        db.Integer, db.ForeignKey("vulnerabilities.id"), nullable=False
    )
    scan_id = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=True)
    uploaded_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))
    uploaded_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)

    def __repr__(self) -> str:
        return f"<Evidence #{self.id} {self.original_filename}>"


# ===========================================================================
# SCAN COMPARISON
# ===========================================================================
class ScanComparison(db.Model):
    """Records the diff between two scans on the same target."""

    __tablename__ = "scan_comparisons"

    id = db.Column(db.Integer, primary_key=True)
    scan_id_new = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False)
    scan_id_old = db.Column(db.Integer, db.ForeignKey("scans.id"), nullable=False)
    new_findings = db.Column(db.Integer, default=0)
    resolved_findings = db.Column(db.Integer, default=0)
    recurring_findings = db.Column(db.Integer, default=0)
    compared_at = db.Column(db.DateTime, default=lambda: datetime.now(timezone.utc))

    def __repr__(self) -> str:
        return f"<ScanComparison new={self.scan_id_new} old={self.scan_id_old}>"
