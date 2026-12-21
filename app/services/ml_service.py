"""
app/services/ml_service.py
===========================
Unsupervised vulnerability clustering using TF-IDF + K-Means.

HONESTY & LIMITATIONS:
  - This module GROUPS findings by textual similarity of their descriptions.
  - It does NOT detect, confirm, or prove vulnerabilities.
  - It does NOT claim classification accuracy because unsupervised clustering
    has no ground-truth label evaluation on live scan output.
  - Human security expertise is always required to interpret findings.

Developed by Bhimani Hub.
"""

import csv
import re
from pathlib import Path

_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _clean_text(text: str) -> str:
    """Strip HTML tags and normalize whitespace before vectorization."""
    if not text:
        return ""
    cleaned = _HTML_TAG_RE.sub(" ", str(text))
    return re.sub(r"\s+", " ", cleaned).strip()


def cluster_texts(texts: list[str], max_clusters: int = 4) -> dict:
    """
    Reusable TF-IDF + K-Means helper for any list of text descriptions.

    Returns a dictionary containing:
      - ok (bool)
      - reason (str)
      - n_samples (int)
      - n_clusters (int)
      - assignments (list[int])
      - clusters (list[dict])  — id, label, size, top_terms, sample_indices
    """
    try:
        from sklearn.cluster import KMeans
        from sklearn.feature_extraction.text import TfidfVectorizer
    except ImportError:
        return {
            "ok": False,
            "reason": "scikit-learn is not installed.",
            "n_samples": len(texts),
            "n_clusters": 0,
            "assignments": [],
            "clusters": [],
        }

    cleaned = [_clean_text(t) for t in texts if _clean_text(t)]
    if len(cleaned) < 3:
        return {
            "ok": False,
            "reason": (
                f"Insufficient data for clustering: found {len(cleaned)} finding(s) with "
                "descriptions. At least 3 non-empty descriptions are required for K-Means."
            ),
            "n_samples": len(cleaned),
            "n_clusters": 0,
            "assignments": [],
            "clusters": [],
        }

    n_clusters = max(2, min(len(cleaned), max_clusters))
    # Avoid creating identical-count singletons when sample count is tiny (e.g. 3 -> 2 clusters)
    if len(cleaned) == 3:
        n_clusters = 2

    vectorizer = TfidfVectorizer(
        stop_words="english",
        max_features=200,
        strip_accents="unicode",
        min_df=1,
    )
    try:
        X = vectorizer.fit_transform(cleaned)
    except ValueError:
        return {
            "ok": False,
            "reason": "Empty vocabulary after stop-word removal.",
            "n_samples": len(cleaned),
            "n_clusters": 0,
            "assignments": [],
            "clusters": [],
        }

    km = KMeans(n_clusters=n_clusters, random_state=42, n_init="auto")
    km.fit(X)
    labels = [int(lbl) for lbl in km.labels_]
    feature_names = vectorizer.get_feature_names_out()

    clusters = []
    for cid in range(n_clusters):
        center = km.cluster_centers_[cid]
        top_idx = center.argsort()[-3:][::-1]
        top_terms = [str(feature_names[i]) for i in top_idx if center[i] > 0]
        if not top_terms:
            top_terms = ["general"]
        member_indices = [i for i, lbl in enumerate(labels) if lbl == cid]
        clusters.append({
            "id": cid,
            "label": f"cluster-{cid}: {', '.join(top_terms)}",
            "top_terms": top_terms,
            "size": len(member_indices),
            "sample_indices": member_indices,
        })

    clusters.sort(key=lambda c: c["size"], reverse=True)
    return {
        "ok": True,
        "reason": "",
        "n_samples": len(cleaned),
        "n_clusters": n_clusters,
        "assignments": labels,
        "clusters": clusters,
    }


def cluster_vulnerabilities(scan_id: int, app) -> dict:
    """
    Assign unsupervised cluster IDs and labels to vulnerabilities in a scan.
    """
    with app.app_context():
        from app.extensions import db
        from app.models import Vulnerability

        vulns = (
            Vulnerability.query.filter_by(scan_id=scan_id)
            .filter(Vulnerability.description != "")
            .filter(Vulnerability.description.isnot(None))
            .all()
        )
        valid_vulns = [v for v in vulns if _clean_text(v.description)]
        texts = [f"{v.name} {v.description}" for v in valid_vulns]

        result = cluster_texts(texts, max_clusters=4)
        if not result["ok"]:
            return result

        label_map = {c["id"]: c["label"] for c in result["clusters"]}
        for vuln, cid in zip(valid_vulns, result["assignments"]):
            vuln.ml_cluster = cid
            vuln.ml_cluster_label = label_map[cid]

        db.session.commit()
        return result


def get_cluster_overview_for_user(user_id: int) -> dict:
    """
    Compute live cluster summary across all vulnerabilities owned by a user.
    Does not mutate DB rows — produces real-time summary & representative items.
    """
    from app.models import Scan, Target, Vulnerability

    target_ids = [t.id for t in Target.query.filter_by(user_id=user_id).all()]
    if not target_ids:
        return {
            "ok": False,
            "reason": "No targets or findings yet. Add a target and record findings to explore ML clustering.",
            "n_samples": 0,
            "n_clusters": 0,
            "clusters": [],
        }
    scan_ids = [s.id for s in Scan.query.filter(Scan.target_id.in_(target_ids)).all()]
    if not scan_ids:
        return {
            "ok": False,
            "reason": "No scans recorded yet. ML clustering runs on scan findings with descriptions.",
            "n_samples": 0,
            "n_clusters": 0,
            "clusters": [],
        }

    vulns = (
        Vulnerability.query.filter(Vulnerability.scan_id.in_(scan_ids))
        .order_by(Vulnerability.found_at.desc())
        .all()
    )
    valid = [v for v in vulns if _clean_text(v.description) or _clean_text(v.name)]
    texts = [f"{v.name or ''} {_clean_text(v.description or '')}".strip() for v in valid]

    res = cluster_texts(texts, max_clusters=4)
    if not res["ok"]:
        return res

    # Enrich each cluster with representative DB findings
    for c in res["clusters"]:
        reps = []
        for idx in c["sample_indices"][:5]:
            v = valid[idx]
            reps.append({
                "id": v.id,
                "name": v.name,
                "severity": v.severity,
                "category": v.category or "Uncategorized",
            })
        c["representative_findings"] = reps

    return res


def load_reference_dataset(base_dir: str | None = None) -> dict:
    """
    Load the documented PBL reference dataset from ml/data/webguard_vulnerability_dataset.csv
    and compute live clustering preview on it.
    """
    root = Path(base_dir) if base_dir else Path(__file__).resolve().parent.parent.parent
    csv_path = root / "ml" / "data" / "webguard_vulnerability_dataset.csv"
    if not csv_path.exists():
        return {"exists": False, "path": str(csv_path), "rows": [], "count": 0, "clustering": None}

    rows = []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows.append(row)

    texts = [
        f"{r.get('title', '')} {r.get('description', '')}".strip()
        for r in rows
    ]
    clustering = cluster_texts(texts, max_clusters=5)
    if clustering["ok"]:
        for c in clustering["clusters"]:
            c["representative_titles"] = [
                rows[idx].get("title", "") for idx in c["sample_indices"][:4]
            ]

    data_origins: dict[str, int] = {}
    for r in rows:
        origin = r.get("data_origin", "unspecified")
        data_origins[origin] = data_origins.get(origin, 0) + 1

    return {
        "exists": True,
        "path": str(csv_path),
        "count": len(rows),
        "data_origins": data_origins,
        "rows": rows[:15],
        "clustering": clustering,
    }
