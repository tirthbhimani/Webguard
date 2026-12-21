# BHIMANI HUB WebGuard
# BHIMANI HUB Manage and Devlop by Tirth Bhimani 
**Web Application Security Assessment Platform** — *Developed by Bhimani Hub*  
IBM SkillsBuild Winter 2026 PBL Submission

> **Authorized Use Only:** BHIMANI HUB WebGuard enforces explicit target authorization before scanning. Only test systems you own or have written permission to assess (e.g., local OWASP Juice Shop or DVWA labs).

---

## Key Features

| Module | Description |
|---|---|
| **Authentication & Settings** | Registration with email format & password checks, Werkzeug password hashing, CSRF protection, safe redirect validation, password change, cookie hardening |
| **Security Dashboard** | Live DB KPIs (targets, scans complete/failed/active, total/critical+high/open/closed findings), Chart.js severity & ML cluster charts, target risk overview |
| **Target Management** | Add, edit, view, and safely delete targets (targets with historical scans are protected from accidental deletion) |
| **Scan Center & History** | Nmap (`-sV -T3`), OWASP ZAP (spider + passive only, localhost-only API), Full combined scans with separate per-scanner outcome tracking, cancellation, target/status filters |
| **Scan Comparison** | Diff two scans of the same target to track New, Resolved/Absent, Persistent, and Severity-Changed findings (saved in `scan_comparisons`) |
| **Vulnerability Intelligence** | 5 severities (`Critical` → `Informational`), classification (`Confirmed`/`Potential`/`Informational`/`False Positive`), CWE, OWASP, method, parameter, scanner source, filters, sorting, pagination |
| **Remediation Center** | 13 structured vulnerability guides with root cause, safe abuse context, vulnerable vs secure code examples, configuration tips, official references, and verification steps |
| **Remediation Tracking & Retesting** | Full workflow (`Open → In Progress → Fixed → Retested → Closed`, plus `False Positive` / `Accepted Risk`). Enforces recorded retest verification (or comparison against a newer scan) before closing, with full audit history |
| **ML Vulnerability Clustering** | Unsupervised TF-IDF + K-Means grouping with HTML cleaning, small-dataset guard (<3 items), Chart.js visualization, and traceable reference dataset preview |
| **Evidence Repository** | Upload, download, and delete evidence files with extension allow-list, magic-byte signature validation, 5 MB limit, UUID filenames, canonical path containment, and ownership checks |
| **HTTP Request/Response Analysis** | Inspect captured data or save manual HTTP request/response logs per finding |
| **PDF Assessment Reports** | ReportLab Platypus reports with cover page, executive summary, scanner outcomes, severity distribution, detailed findings, evidence references, remediation status, limitations, headers/footers, and page numbers |
| **System Health Center** | Checks Python, Flask, SQLite DB, Nmap, OWASP ZAP (localhost-only, secret-safe), scikit-learn, ReportLab, and dependencies with live test buttons and official install guides |
| **Responsive SaaS UI** | Dark navy/charcoal theme, cyan/green accents, working mobile sidebar toggle, breadcrumbs, accessible empty/error/loading states |

---

## Architecture

```text
WebGurad/
├── run.py                          # Local entry point (127.0.0.1:5000)
├── requirements.txt                # Runtime dependencies
├── requirements-dev.txt            # Runtime + pytest dependencies
├── test_phase1.py                  # Phase 1 smoke checks (10 checks)
├── app/
│   ├── __init__.py                 # App factory, migrations, security headers, error handlers
│   ├── config.py                   # Dev / Prod / Test config + localhost URL validator
│   ├── extensions.py               # SQLAlchemy, Flask-Login, CSRFProtect
│   ├── models.py                   # User, Target, Scan, Vulnerability, RemediationHistory, Evidence, ScanComparison
│   ├── routes/                     # 12 Flask blueprints
│   │   ├── auth.py
│   │   ├── dashboard.py
│   │   ├── targets.py
│   │   ├── scans.py
│   │   ├── vulnerabilities.py
│   │   ├── remediation.py
│   │   ├── ml_insights.py
│   │   ├── evidence.py
│   │   ├── http_analysis.py
│   │   ├── reports.py
│   │   ├── system_health.py
│   │   └── settings.py
│   ├── services/                   # Core business & integration logic
│   │   ├── nmap_service.py
│   │   ├── zap_service.py
│   │   ├── scan_runner.py
│   │   ├── ml_service.py
│   │   ├── remediation_service.py
│   │   ├── system_health_service.py
│   │   ├── evidence_service.py
│   │   └── pdf_service.py
│   └── templates/                  # Jinja2 templates across all modules
├── static/
│   ├── css/webguard.css            # Cybersecurity SaaS dark theme + responsive rules
│   └── js/
│       ├── charts.js               # Chart.js severity & cluster charts
│       └── scan_poll.js            # Safe DOM status polling (no innerHTML)
├── ml/data/
│   ├── webguard_vulnerability_dataset.csv   # 30 curated OWASP/CWE taxonomy entries
│   └── README.md                   # Dataset provenance, schema, and limitations
├── tests/
│   ├── test_mvp.py                 # 21 core integration tests (temp-dir isolated)
│   ├── test_regression.py          # 16 regression tests
│   └── test_platform_v2.py         # 15 security & v2 feature tests
└── submission/
    ├── generate_pbl_report.py      # Generates the formal PBL submission PDF
    ├── BHIMANI_HUB_WebGuard_PBL_Report.pdf
    └── README.md                   # Screenshot checklist & submission guide
```

---

## Prerequisites

- **Python 3.10+** (verified on Python 3.10.11)
- **Optional — Nmap**: Download manually from https://nmap.org/download.html
- **Optional — OWASP ZAP**: Download manually from https://www.zaproxy.org/download/

> WebGuard remains fully usable for target management, remediation guides, evidence, ML reference clustering, and PDF reporting even when Nmap or OWASP ZAP are not installed.

---

## Installation & Setup (Windows PowerShell)

```powershell
# 1. Navigate to the project folder
cd E:\WebGurad

# 2. Activate the existing virtual environment (or create one if cloning fresh)
.\venv\Scripts\Activate.ps1

# 3. Install runtime dependencies (and dev dependencies for testing)
pip install -r requirements.txt
pip install -r requirements-dev.txt

# 4. Copy .env.example to .env and fill in strong random values (never commit .env)
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_hex(32))"
```

## Running the Application

```powershell
venv\Scripts\python.exe run.py
```

Open **http://127.0.0.1:5000** in your browser.

---

## Running Tests

```powershell
# Full pytest suite (uses in-memory SQLite + temp upload dirs)
venv\Scripts\python.exe -m pytest tests -v --tb=short

# Phase 1 smoke test
venv\Scripts\python.exe test_phase1.py

# Dependency check
venv\Scripts\python.exe -m pip check
```

## Machine Learning Dataset & Honesty Note

`ml/data/webguard_vulnerability_dataset.csv` contains **30 curated educational reference entries** synthesized from publicly documented OWASP Top 10 (2021), OWASP Cheat Sheets, and MITRE CWE definitions. Every row is explicitly tagged `data_origin=curated_reference_taxonomy`.

- It is **not** live Nmap/ZAP scan data or fabricated target findings.
- TF-IDF + K-Means groups similar text descriptions only. It does **not** detect or prove vulnerabilities, and no supervised accuracy percentage is claimed.

## Security Highlights

- `innerHTML` removed from `scan_poll.js` (DOM XSS fix).
- Strict `is_safe_redirect_target()` blocks `//evil.com`, backslashes, and external URLs.
- `ZAP_BASE_URL` restricted strictly to `localhost` / `127.0.0.1` / `::1`.
- Production startup rejects fallback/weak `SECRET_KEY`.
- `HttpOnly` and `SameSite=Lax` cookies; `Secure=True` in production HTTPS configs.
- Global response headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`.
- Evidence uploads validate extension allow-list, magic-byte signatures, size limits, UUID filenames, and canonical path containment (`relative_to`).
- `scan_runner.py` records separate Nmap/ZAP outcomes in `scanner_summary` so Nmap failures are never silently masked.
- Non-destructive `ALTER TABLE` migrations preserve all existing SQLite records.

---

## Developer Attribution

**Developed by Bhimani Hub**  
Provided strictly for educational use and authorized security testing.
