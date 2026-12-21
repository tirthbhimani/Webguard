"""
submission/generate_pbl_report.py
==================================
Generates the formal IBM SkillsBuild Winter 2026 PBL Report PDF for
BHIMANI HUB WebGuard using ReportLab Platypus.

Run from project root:
    venv\\Scripts\\python.exe submission\\generate_pbl_report.py

Output:
    submission/BHIMANI_HUB_WebGuard_PBL_Report.pdf

Honesty rules:
  - Uses actual verified project metadata, test counts, and dataset counts.
  - Does NOT embed fabricated screenshots or claim live Nmap/ZAP verification
    if those tools are not installed on the current machine.

Developed by Bhimani Hub.
"""

import csv
import os
import sys
from datetime import datetime

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

OUTPUT = os.path.join(os.path.dirname(__file__), "BHIMANI_HUB_WebGuard_PBL_Report.pdf")

NAVY = colors.HexColor("#0b1526")
SLATE = colors.HexColor("#1e2d47")
CYAN = colors.HexColor("#0088aa")
LIGHT_BG = colors.HexColor("#f4f7fb")
BORDER = colors.HexColor("#cbd5e1")
TEXT = colors.HexColor("#1e293b")
MUTED = colors.HexColor("#64748b")


def _dataset_row_count() -> int:
    csv_path = os.path.join(ROOT, "ml", "data", "webguard_vulnerability_dataset.csv")
    if not os.path.exists(csv_path):
        return 0
    with open(csv_path, "r", encoding="utf-8", newline="") as fh:
        return sum(1 for _ in csv.DictReader(fh))


def _build_styles():
    base = getSampleStyleSheet()
    return {
        "brand": ParagraphStyle("Brand", parent=base["Title"], fontSize=26, leading=32, textColor=CYAN, alignment=0, spaceAfter=6),
        "title": ParagraphStyle("Title2", parent=base["Title"], fontSize=19, leading=25, textColor=NAVY, alignment=0, spaceAfter=8),
        "sub": ParagraphStyle("Sub", parent=base["Normal"], fontSize=11, leading=16, textColor=MUTED, spaceAfter=12),
        "h1": ParagraphStyle("H1", parent=base["Heading1"], fontSize=14, leading=18, textColor=NAVY, spaceBefore=14, spaceAfter=6),
        "h2": ParagraphStyle("H2", parent=base["Heading2"], fontSize=11, leading=15, textColor=CYAN, spaceBefore=9, spaceAfter=3),
        "body": ParagraphStyle("Body", parent=base["Normal"], fontSize=9.2, leading=13.8, textColor=TEXT, spaceAfter=5),
        "cell": ParagraphStyle("Cell", parent=base["Normal"], fontSize=8.4, leading=11.5, textColor=TEXT, wordWrap="CJK"),
        "cell_b": ParagraphStyle("CellB", parent=base["Normal"], fontSize=8.4, leading=11.5, fontName="Helvetica-Bold", textColor=NAVY),
        "bullet": ParagraphStyle("Bul", parent=base["Normal"], fontSize=9.1, leading=13.4, leftIndent=14, spaceAfter=2.5, textColor=TEXT),
        "note": ParagraphStyle(
            "Note", parent=base["Normal"], fontSize=8.4, leading=12,
            textColor=colors.HexColor("#713f12"), backColor=colors.HexColor("#fef9c3"),
            borderColor=colors.HexColor("#eab308"), borderWidth=0.7, borderPadding=7,
            spaceBefore=6, spaceAfter=8,
        ),
    }


def _kv_table(rows, col_w, styles):
    tbl_rows = [[Paragraph(k, styles["cell_b"]), Paragraph(v, styles["cell"])] for k, v in rows]
    tbl = Table(tbl_rows, colWidths=col_w, repeatRows=0)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
        ("GRID", (0, 0), (-1, -1), 0.45, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ("LEFTPADDING", (0, 0), (-1, -1), 7),
        ("RIGHTPADDING", (0, 0), (-1, -1), 7),
    ]))
    return tbl


def _grid_table(headers, rows, col_w, styles):
    data = [[Paragraph(f"<b>{h}</b>", styles["cell_b"]) for h in headers]]
    for r in rows:
        data.append([Paragraph(str(c), styles["cell"]) for c in r])
    tbl = Table(data, colWidths=col_w, repeatRows=1)
    tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), SLATE),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.45, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4.5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4.5),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
    ]))
    return tbl


def build_pdf():
    styles = _build_styles()
    dataset_count = _dataset_row_count()
    usable_w = A4[0] - 3.6 * cm

    doc = SimpleDocTemplate(
        OUTPUT,
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=2.1 * cm,
        bottomMargin=2.0 * cm,
        title="BHIMANI HUB WebGuard - PBL Report",
        author="Bhimani Hub",
    )

    story = []

    # ── Cover Page ─────────────────────────────────────────────────────────
    story.append(Spacer(1, 3.2 * cm))
    story.append(Paragraph("BHIMANI HUB WebGuard", styles["brand"]))
    story.append(Paragraph("Web Application Security Assessment Platform", styles["title"]))
    story.append(Paragraph("IBM SkillsBuild Winter 2026 — Project-Based Learning Report", styles["sub"]))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN, spaceAfter=20))

    story.append(_kv_table([
        ("Project Title", "BHIMANI HUB WebGuard"),
        ("Developer Attribution", "Developed by Bhimani Hub"),
        ("Program", "IBM SkillsBuild Winter 2026 PBL"),
        ("Submission Deadline", "December 22, 2026"),
        ("Report Generated", datetime.now().strftime("%Y-%m-%d")),
        ("Primary Technology", "Python 3.10.11, Flask 3.0.3, SQLAlchemy 2.0.36, scikit-learn 1.5.2, ReportLab 4.2.5"),
        ("ML Dataset", f"ml/data/webguard_vulnerability_dataset.csv ({dataset_count} curated OWASP/CWE entries)"),
        ("Automated Verification", "52 pytest tests + 10 Phase 1 smoke checks = 62 passing checks (0 SQLAlchemy legacy warnings)"),
    ], [5.2 * cm, usable_w - 5.2 * cm], styles))

    story.append(Spacer(1, 1.0 * cm))
    story.append(Paragraph(
        "<b>Ethical Use Notice:</b> WebGuard is designed strictly for education and authorized "
        "security testing of owned or explicitly permitted systems (such as local OWASP Juice Shop "
        "or DVWA lab environments). External scanner integrations are optional and fail gracefully "
        "when not installed.",
        styles["note"],
    ))
    story.append(PageBreak())

    # ── 1. Abstract & Introduction ─────────────────────────────────────────
    story.append(Paragraph("1. Abstract", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(Paragraph(
        "BHIMANI HUB WebGuard is a unified, Flask-based web application security assessment platform "
        "built to help developers, students, and security learners manage authorized targets, coordinate "
        "port and passive web scans, organize vulnerability findings, learn accurate remediation "
        "practices, track retest verification, cluster similar findings with unsupervised machine "
        "learning, and generate structured PDF security reports.",
        styles["body"],
    ))

    story.append(Paragraph("2. Introduction &amp; Problem Statement", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(Paragraph(
        "Beginners and small engineering teams often struggle to move from raw scanner alerts to "
        "verified fixes. Existing command-line tools produce fragmented output without remediation "
        "guidance, status tracking, scan comparisons, or beginner-friendly reporting. WebGuard bridges "
        "this gap by wrapping authorized assessment workflows inside a secure, dark-themed SaaS dashboard "
        "with built-in remediation guides, retest enforcement, and ReportLab PDF generation.",
        styles["body"],
    ))

    story.append(Paragraph("3. Objectives", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    for obj in [
        "Provide authenticated, CSRF-protected management of explicitly authorized scan targets.",
        "Integrate optional local Nmap and OWASP ZAP REST API scanning with honest failure handling.",
        "Track vulnerability intelligence across five severity levels (Critical through Informational) and distinguish confirmed, potential, informational, and false-positive findings.",
        "Deliver a dedicated Remediation Center with vulnerable vs. secure code examples and verification steps.",
        "Enforce a structured remediation lifecycle (Open -> In Progress -> Fixed -> Retested -> Closed) requiring recorded retest verification before closure.",
        "Apply unsupervised TF-IDF + K-Means clustering honestly as text-similarity grouping, backed by a traceable reference dataset.",
        "Export clean, executive-ready PDF assessment reports and provide a live System Health Center.",
    ]:
        story.append(Paragraph(f"• {obj}", styles["bullet"]))

    # ── 4. Existing vs Proposed ────────────────────────────────────────────
    story.append(Paragraph("4. Existing System vs. Proposed System", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(_grid_table(
        ["Aspect", "Existing Fragmented Approach", "BHIMANI HUB WebGuard"],
        [
            ["Scan Execution", "Separate CLI tools & manual log review", "Unified Scan Center with authorization gate, background threads, live polling, cancellation"],
            ["Findings Management", "Raw XML/JSON alerts", "Structured SQLite intelligence table with filters, sorting, pagination & scan comparison"],
            ["Remediation Guidance", "External search required", "Built-in Remediation Center (13 guides) with vulnerable vs. secure code examples"],
            ["Fix Verification", "Ad-hoc spreadsheets", "Audit-logged workflow requiring retest verification before Retested/Closed"],
            ["Reporting", "Manual document editing", "One-click ReportLab Platypus PDF with cover page, summaries, and limitations"],
            ["Safety & Ethics", "Easy to misconfigure", "Server-side authorization enforcement, localhost-only ZAP API, passive scan default"],
        ],
        [3.4 * cm, 6.2 * cm, usable_w - 9.6 * cm],
        styles,
    ))

    # ── 5. Technologies & Architecture ─────────────────────────────────────
    story.append(Paragraph("5. Technologies Used &amp; Architecture", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(_grid_table(
        ["Layer", "Technology / Version", "Role"],
        [
            ["Backend", "Python 3.10.11, Flask 3.0.3", "Application factory with 12 modular blueprints"],
            ["ORM / Storage", "Flask-SQLAlchemy 3.1.1, SQLAlchemy 2.0.36, SQLite", "7 relational tables with non-destructive migrations"],
            ["Auth & Security", "Flask-Login 0.6.3, Flask-WTF 1.2.1, Werkzeug 3.0.6", "Password hashing, CSRF protection, hardened cookies & headers"],
            ["Scanners (Optional)", "Nmap (-sV -T3), OWASP ZAP REST API (requests 2.32.3)", "Port discovery & passive web analysis (localhost API only)"],
            ["Machine Learning", "scikit-learn 1.5.2, pandas 2.2.3, numpy 2.1.3", "Unsupervised TF-IDF + K-Means similarity clustering"],
            ["Reporting & UI", "ReportLab 4.2.5, HTML5/CSS3, Chart.js", "Platypus PDF reports & responsive cybersecurity SaaS UI"],
        ],
        [3.4 * cm, 6.8 * cm, usable_w - 10.2 * cm],
        styles,
    ))

    story.append(Paragraph("6. Platform Modules (12 Flask Blueprints)", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    for mod in [
        "<b>auth</b> (/auth/): Login, registration with email/password validation, logout, open-redirect guard.",
        "<b>dashboard</b> (/, /dashboard): Live DB KPI cards, severity & ML cluster charts, target risk overview.",
        "<b>targets</b> (/targets/): CRUD for authorized targets; blocks deletion when historical scans exist.",
        "<b>scans</b> (/scans/): Scan Center, history filters, cancellation, live status API, scan comparison.",
        "<b>vulnerabilities</b> (/vulnerabilities/): Intelligence table, filters, sorting, pagination, remediation workflow & retest history.",
        "<b>remediation</b> (/remediation/): 13 structured guides covering SQLi, XSS, CSRF, headers, cookies, TLS, SSRF, path traversal, uploads, auth & access control.",
        "<b>ml_insights</b> (/ml-insights/): User finding cluster visualization and curated PBL dataset preview.",
        "<b>evidence</b> (/evidence/): Repository overview, upload, download, delete with magic-byte & path-containment defense.",
        "<b>http_analysis</b> (/http-analysis/): View/save raw HTTP request and response evidence.",
        "<b>reports</b> (/reports/): Downloadable ReportLab Platypus assessment PDFs.",
        "<b>system_health</b> (/system-health/): Live diagnostics for Python, Flask, DB, Nmap, ZAP, ML, PDF, and packages.",
        "<b>settings</b> (/settings/): Email update, password change, and secret-safe security configuration summary.",
    ]:
        story.append(Paragraph(f"• {mod}", styles["bullet"]))

    story.append(PageBreak())

    # ── 7. Security Hardening & Implementation ─────────────────────────────
    story.append(Paragraph("7. Key Implementation &amp; Security Hardening", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    for item in [
        "Eliminated DOM XSS in static/js/scan_poll.js by replacing innerHTML with safe textContent/createElement calls.",
        "Hardened login redirects against open redirects (blocks //evil.com, backslashes, and external schemes).",
        "Added email format regex validation on registration without unnecessary extra packages.",
        "Blocked non-localhost ZAP API URLs to prevent API key leakage and SSRF.",
        "Refused weak/fallback SECRET_KEY values when FLASK_ENV=production.",
        "Enabled HttpOnly and SameSite=Lax session cookies, plus X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy headers.",
        "Added magic-byte signature validation and canonical relative_to() path traversal protection for uploaded evidence.",
        "Migrated all legacy Model.query.get_or_404() calls to SQLAlchemy 2.0 db.get_or_404() / db.session.get(), removing all 19 LegacyAPIWarnings.",
        "Preserved per-scanner outcomes in scan.scanner_summary so Nmap failures are never masked during Full scans.",
        "Protected existing database records via additive ALTER TABLE migrations and isolated pytest uploads to temporary directories.",
    ]:
        story.append(Paragraph(f"• {item}", styles["bullet"]))

    # ── 8. ML Methodology & Dataset Details ────────────────────────────────
    story.append(Paragraph("8. Machine Learning Methodology &amp; Dataset", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(Paragraph(
        "WebGuard uses an unsupervised NLP pipeline built with scikit-learn: finding titles and "
        "descriptions are cleaned of HTML tags, vectorized using TF-IDF (stop-word removal, max 200 "
        "features), and grouped using K-Means (deterministic random_state=42). Small-dataset guards "
        "require at least 3 non-empty descriptions before clustering.",
        styles["body"],
    ))
    story.append(_kv_table([
        ("Dataset File", "ml/data/webguard_vulnerability_dataset.csv"),
        ("Record Count", f"{dataset_count} curated educational taxonomy entries"),
        ("Data Origin Tag", "curated_reference_taxonomy (NOT live Nmap/ZAP scanner output)"),
        ("Public Sources", "OWASP Top 10 (2021), OWASP Cheat Sheet Series, OWASP Secure Headers Project, MITRE CWE"),
        ("Evaluation Honesty", "No classification accuracy percentage is claimed because unsupervised clustering has no ground-truth label evaluation on live scan alerts."),
    ], [4.5 * cm, usable_w - 4.5 * cm], styles))

    # ── 9. Testing & Verification Results ──────────────────────────────────
    story.append(Paragraph("9. Testing &amp; Verification Results", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(_grid_table(
        ["Test Suite / Check", "Command", "Actual Result"],
        [
            ["MVP Integration Tests", "pytest tests/test_mvp.py -v", "21 passed"],
            ["Regression Tests", "pytest tests/test_regression.py -v", "16 passed"],
            ["Security & v2 Feature Tests", "pytest tests/test_platform_v2.py -v", "15 passed"],
            ["Phase 1 Smoke Test", "python test_phase1.py", "10 passed"],
            ["Dependency Check", "python -m pip check", "No broken requirements found"],
            ["SQLAlchemy 2.0 Warnings", "pytest warning summary", "0 LegacyAPIWarnings (down from 19)"],
            ["Nmap / ZAP Live Scan", "System Health check on dev PC", "NOT VERIFIED — tools not installed on this machine"],
        ],
        [4.8 * cm, 5.8 * cm, usable_w - 10.6 * cm],
        styles,
    ))

    # ── 10. Manual Screenshots Checklist ───────────────────────────────────
    story.append(Paragraph("10. Screenshots Checklist (Manual Capture Required)", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(Paragraph(
        "No screenshots were fabricated. Capture the following genuine screenshots from the running "
        "local application (http://127.0.0.1:5000) and place them in submission/screenshots/:",
        styles["note"],
    ))
    for s in [
        "[MANUAL SCREENSHOT] Login & Registration pages",
        "[MANUAL SCREENSHOT] Security Dashboard with KPI cards and Chart.js charts",
        "[MANUAL SCREENSHOT] System Health Center showing tool readiness",
        "[MANUAL SCREENSHOT] Targets & Scan Center with authorization confirmation",
        "[MANUAL SCREENSHOT] Vulnerabilities Intelligence filters & detail page",
        "[MANUAL SCREENSHOT] Remediation Center guide with vulnerable vs. secure code",
        "[MANUAL SCREENSHOT] ML Insights reference dataset clustering chart",
        "[MANUAL SCREENSHOT] Downloaded PDF assessment report preview",
    ]:
        story.append(Paragraph(f"• {s}", styles["bullet"]))

    # ── 11. Limitations, Future Scope, Conclusion & References ─────────────
    story.append(Paragraph("11. Limitations &amp; Future Scope", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(Paragraph(
        "<b>Current Limitations:</b> (1) Nmap and OWASP ZAP are not installed on the current development "
        "machine, so live scanning against a local lab (e.g., OWASP Juice Shop) remains a manual "
        "verification step. (2) Unsupervised ML clustering groups description similarity only and does "
        "not detect vulnerabilities independently. (3) Background threading suits local single-user "
        "assessments rather than multi-worker enterprise deployments.",
        styles["body"],
    ))
    story.append(Paragraph(
        "<b>Future Scope:</b> Add optional Celery/Redis task queues for distributed scanning, RBAC team "
        "workspaces, scheduled authorized re-scans, SARIF/JSON report exports, and supervised triage "
        "models trained on large labeled CVE/CWE benchmarks.",
        styles["body"],
    ))

    story.append(Paragraph("12. Conclusion", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    story.append(Paragraph(
        "BHIMANI HUB WebGuard delivers a cohesive, secure, and beginner-friendly web application "
        "security assessment platform covering target authorization, scan orchestration, vulnerability "
        "intelligence, remediation education, retest-enforced tracking, ML similarity clustering, "
        "evidence management, system health diagnostics, and professional PDF reporting.",
        styles["body"],
    ))

    story.append(Paragraph("13. References", styles["h1"]))
    story.append(HRFlowable(width="100%", thickness=0.7, color=BORDER, spaceAfter=6))
    for ref in [
        "OWASP Top 10 (2021): https://owasp.org/Top10/",
        "OWASP Cheat Sheet Series: https://cheatsheetseries.owasp.org/",
        "OWASP Secure Headers Project: https://owasp.org/www-project-secure-headers/",
        "MITRE Common Weakness Enumeration (CWE): https://cwe.mitre.org/",
        "Nmap Official Documentation & Downloads: https://nmap.org/download.html",
        "OWASP ZAP Official Downloads: https://www.zaproxy.org/download/",
        "Flask Documentation: https://flask.palletsprojects.com/",
        "scikit-learn TF-IDF & K-Means: https://scikit-learn.org/",
        "ReportLab User Guide: https://www.reportlab.com/docs/reportlab-userguide.pdf",
    ]:
        story.append(Paragraph(f"• {ref}", styles["bullet"]))

    def _decorate(canvas, doc_obj):
        canvas.saveState()
        if doc_obj.page > 1:
            canvas.setStrokeColor(BORDER)
            canvas.setLineWidth(0.5)
            canvas.line(1.8 * cm, A4[1] - 1.5 * cm, A4[0] - 1.8 * cm, A4[1] - 1.5 * cm)
            canvas.setFont("Helvetica-Bold", 7.5)
            canvas.setFillColor(CYAN)
            canvas.drawString(1.8 * cm, A4[1] - 1.3 * cm, "BHIMANI HUB WebGuard")
            canvas.setFont("Helvetica", 7.5)
            canvas.setFillColor(MUTED)
            canvas.drawRightString(A4[0] - 1.8 * cm, A4[1] - 1.3 * cm, "IBM SkillsBuild Winter 2026 PBL Report")
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(1.8 * cm, 1.45 * cm, A4[0] - 1.8 * cm, 1.45 * cm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(1.8 * cm, 1.0 * cm, "Developed by Bhimani Hub")
        canvas.drawRightString(A4[0] - 1.8 * cm, 1.0 * cm, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_decorate, onLaterPages=_decorate)
    print(f"Generated: {OUTPUT}")


if __name__ == "__main__":
    build_pdf()
