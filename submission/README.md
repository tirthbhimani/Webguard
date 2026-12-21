# BHIMANI HUB WebGuard — PBL Submission Guide

**IBM SkillsBuild Winter 2026 Project-Based Learning**  
**Developed by Bhimani Hub**

## Submission Contents

| Item | Path | Status |
|---|---|---|
| Formal PBL Report PDF | `submission/BHIMANI_HUB_WebGuard_PBL_Report.pdf` | Generated via `generate_pbl_report.py` |
| Report Generator | `submission/generate_pbl_report.py` | Included |
| Runtime Dependencies | `requirements.txt` | Included |
| Dev/Test Dependencies | `requirements-dev.txt` | Included |
| ML Reference Dataset | `ml/data/webguard_vulnerability_dataset.csv` | Included (30 curated OWASP/CWE rows) |
| Dataset Documentation | `ml/data/README.md` | Included |
| Project README | `README.md` | Updated |
| Source Code | `app/`, `static/`, `run.py` | Complete |
| Automated Tests | `tests/`, `test_phase1.py` | Included |

## Regenerate the PBL Report PDF

```powershell
cd E:\WebGurad
venv\Scripts\python.exe submission\generate_pbl_report.py
```

## Manual Screenshots Checklist (capture from live running app)

Save genuine screenshots under `submission/screenshots/` before final submission:

- [ ] `01_login.png` — Login page (`/auth/login`)
- [ ] `02_dashboard.png` — Security Dashboard with KPI cards & Chart.js (`/dashboard`)
- [ ] `03_system_health.png` — System Health Center (`/system-health/`)
- [ ] `04_targets.png` — Targets management page (`/targets/`)
- [ ] `05_scan_center.png` — Scan Center with authorization checkbox (`/scans/start`)
- [ ] `06_vulnerabilities.png` — Vulnerability Intelligence list with filters (`/vulnerabilities/`)
- [ ] `07_remediation_center.png` — Remediation Center guides (`/remediation/`)
- [ ] `08_remediation_detail.png` — SQL Injection vulnerable vs secure code example (`/remediation/sql-injection`)
- [ ] `09_ml_insights.png` — ML Insights & reference dataset clusters (`/ml-insights/`)
- [ ] `10_pdf_report.png` — Generated assessment PDF report opened in viewer

## Optional Live Scanner Verification

Nmap and OWASP ZAP are not installed on this development machine. If you wish to capture live scanner screenshots before submission:

1. Install **Nmap** from https://nmap.org/download.html and verify `nmap --version`.
2. Install **OWASP ZAP** from https://www.zaproxy.org/download/ and keep its API on `localhost:8080`.
3. Add your ZAP API key to your local `.env` (never commit `.env`).
4. Run a local authorized lab target such as OWASP Juice Shop (`http://localhost:3000`) — never scan third-party public websites without explicit written authorization.

Developed by Bhimani Hub.
