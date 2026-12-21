# WebGuard ML Reference Dataset

**File:** `ml/data/webguard_vulnerability_dataset.csv`  
**Rows:** 30 documented vulnerability taxonomy entries  
**Collection Date:** 2026-12-21  
**Data Origin:** `curated_reference_taxonomy`

## Source & Honesty Notice

This dataset is a **curated educational reference taxonomy** synthesized from publicly documented vulnerability definitions published by:

- **OWASP Top 10 (2021)** — https://owasp.org/Top10/
- **OWASP Cheat Sheet Series** — https://cheatsheetseries.owasp.org/
- **OWASP Secure Headers Project** — https://owasp.org/www-project-secure-headers/
- **MITRE Common Weakness Enumeration (CWE)** — https://cwe.mitre.org/

**Important:**
- These entries are **NOT live Nmap or OWASP ZAP scan outputs**.
- They are **NOT fabricated customer/target vulnerabilities**.
- They are included strictly so the TF-IDF + K-Means unsupervised clustering pipeline (`app/services/ml_service.py`) has a clean, reproducible, traceable dataset for demonstration and PBL review.

## Schema

| Column | Description |
|---|---|
| `id` | Sequential row identifier (1–30) |
| `title` | Concise vulnerability name |
| `category` | Grouping category aligned with WebGuard Remediation Center |
| `cwe_id` | Public MITRE CWE identifier |
| `owasp_category` | OWASP Top 10 (2021) category |
| `typical_severity` | Commonly assigned severity level |
| `description` | Technical summary used as TF-IDF input |
| `remediation_summary` | High-level mitigation guidance |
| `source` | Public standards reference |
| `data_origin` | Explicitly marked `curated_reference_taxonomy` |
| `collected_date` | ISO date compiled |
| `license_note` | Origin & usage note |

## Preprocessing & Limitations

1. HTML tags are stripped and whitespace normalized before vectorization.
2. Text is vectorized with `TfidfVectorizer(stop_words="english", max_features=200, strip_accents="unicode")`.
3. `KMeans(n_clusters=min(n, 5), random_state=42, n_init="auto")` groups descriptions by textual similarity.
4. **No accuracy percentage is claimed**: unsupervised clustering groups similar wording only and does not prove exploitability or detect vulnerabilities independently.
5. Small-dataset guard: clustering requires at least 3 non-empty descriptions.

Developed by Bhimani Hub.
