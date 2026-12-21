"""
app/services/pdf_service.py
============================
PDF report generation using ReportLab Platypus.

Produces a structured, presentation-ready security assessment report with:
  - Dedicated cover page (branding, target, scan metadata, attribution)
  - Executive summary & severity breakdown table (Critical -> Informational)
  - Scanner outcome summary (preserving Nmap/ZAP individual status)
  - Detailed findings table/cards with wrapped text, evidence references,
    potential impact, remediation recommendations, status, and retest result
  - Limitations, disclaimer, and conclusion
  - Running headers, footers, and page numbers ("Developed by Bhimani Hub")

Developed by Bhimani Hub.
"""

import io
import json
from datetime import datetime, timezone


def generate_report(scan_id: int, app) -> bytes:
    """
    Build a PDF assessment report for the given scan.

    Raises:
        RuntimeError: if reportlab is not installed.
        LookupError: if scan_id does not exist.
    """
    try:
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
    except ImportError as exc:
        raise RuntimeError(
            "ReportLab is not installed. Run: pip install reportlab"
        ) from exc

    with app.app_context():
        import sqlalchemy

        from app.extensions import db
        from app.models import Scan

        scan = db.session.get(Scan, scan_id)
        if scan is None:
            raise LookupError(f"Scan #{scan_id} not found.")
        target = scan.target
        vulns = (
            scan.vulnerabilities.order_by(
                sqlalchemy.text(
                    "CASE severity "
                    "WHEN 'Critical' THEN 1 "
                    "WHEN 'High' THEN 2 "
                    "WHEN 'Medium' THEN 3 "
                    "WHEN 'Low' THEN 4 "
                    "ELSE 5 END"
                )
            ).all()
        )
        # Snapshot evidence filenames inside app context
        findings_data = []
        for v in vulns:
            ev_names = [e.original_filename for e in v.evidence_files.all()]
            findings_data.append({
                "name": v.name or "",
                "severity": v.severity or "Informational",
                "classification": v.finding_classification or "Potential",
                "confidence": v.confidence or "Not specified",
                "scanner_source": (v.scanner_source or scan.scan_type or "").upper(),
                "category": v.category or "General",
                "owasp_category": v.owasp_category or "",
                "cwe_id": v.cwe_id or "",
                "affected_url": v.affected_url or "",
                "http_method": v.http_method or "",
                "parameter": v.parameter or "",
                "description": v.description or "",
                "potential_impact": v.potential_impact or "",
                "solution": v.solution or "",
                "status": v.status or "Open",
                "retest_result": v.retest_result or "",
                "retest_date": v.retest_date.strftime("%Y-%m-%d") if v.retest_date else "",
                "remediation_notes": v.remediation_notes or "",
                "evidence_names": ev_names,
            })

        scan_meta = {
            "id": scan.id,
            "scan_type": scan.scan_type.upper(),
            "status": scan.status,
            "started_at": scan.started_at.strftime("%Y-%m-%d %H:%M UTC") if scan.started_at else "Not recorded",
            "completed_at": scan.completed_at.strftime("%Y-%m-%d %H:%M UTC") if scan.completed_at else "In Progress",
            "error_message": scan.error_message or "",
            "scanner_summary": _parse_json(scan.scanner_summary),
            "target_name": target.name if target else "Unknown",
            "target_url": target.url if target else "Unknown",
            "target_auth_note": (target.authorization_note if target else "") or "Owner confirmed",
        }

    # Severity counts
    order = ["Critical", "High", "Medium", "Low", "Informational"]
    counts = {s: 0 for s in order}
    status_counts: dict[str, int] = {}
    for f in findings_data:
        sev = f["severity"] if f["severity"] in counts else "Informational"
        counts[sev] += 1
        st = f["status"]
        status_counts[st] = status_counts.get(st, 0) + 1

    # Colors
    NAVY = colors.HexColor("#0b1526")
    SLATE = colors.HexColor("#1e2d47")
    CYAN = colors.HexColor("#0088aa")
    LIGHT_BG = colors.HexColor("#f4f7fb")
    BORDER = colors.HexColor("#cbd5e1")
    TEXT = colors.HexColor("#1e293b")
    MUTED = colors.HexColor("#64748b")

    sev_colors = {
        "Critical": colors.HexColor("#991b1b"),
        "High": colors.HexColor("#dc2626"),
        "Medium": colors.HexColor("#d97706"),
        "Low": colors.HexColor("#2563eb"),
        "Informational": colors.HexColor("#475569"),
    }

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=1.8 * cm,
        leftMargin=1.8 * cm,
        topMargin=2.1 * cm,
        bottomMargin=2.0 * cm,
        title=f"WebGuard Report - {scan_meta['target_name']}",
        author="BHIMANI HUB WebGuard",
    )

    styles = getSampleStyleSheet()
    s_cover_brand = ParagraphStyle(
        "CoverBrand", parent=styles["Title"], fontSize=28, leading=34,
        textColor=CYAN, spaceAfter=6, alignment=0,
    )
    s_cover_title = ParagraphStyle(
        "CoverTitle", parent=styles["Title"], fontSize=20, leading=26,
        textColor=NAVY, spaceAfter=14, alignment=0,
    )
    s_h1 = ParagraphStyle(
        "WGH1", parent=styles["Heading1"], fontSize=14, leading=18,
        textColor=NAVY, spaceBefore=14, spaceAfter=6,
    )
    s_h2 = ParagraphStyle(
        "WGH2", parent=styles["Heading2"], fontSize=10.5, leading=14,
        textColor=CYAN, spaceBefore=8, spaceAfter=4,
    )
    s_body = ParagraphStyle(
        "WGBody", parent=styles["Normal"], fontSize=9, leading=13,
        textColor=TEXT, spaceAfter=4, wordWrap="CJK",
    )
    s_small = ParagraphStyle(
        "WGSmall", parent=styles["Normal"], fontSize=8, leading=11,
        textColor=MUTED, wordWrap="CJK",
    )
    s_cell = ParagraphStyle(
        "WGCell", parent=styles["Normal"], fontSize=8.5, leading=11.5,
        textColor=TEXT, wordWrap="CJK",
    )
    s_cell_bold = ParagraphStyle(
        "WGCellBold", parent=s_cell, fontName="Helvetica-Bold", textColor=NAVY,
    )
    s_disclaimer = ParagraphStyle(
        "WGDisclaimer", parent=styles["Normal"], fontSize=8.5, leading=12,
        textColor=colors.HexColor("#713f12"), backColor=colors.HexColor("#fef9c3"),
        borderColor=colors.HexColor("#eab308"), borderWidth=0.75, borderPadding=8,
        spaceBefore=8, spaceAfter=10,
    )

    story = []
    usable_w = A4[0] - 3.6 * cm

    # ── COVER PAGE ─────────────────────────────────────────────────────────
    story.append(Spacer(1, 3.0 * cm))
    story.append(Paragraph("BHIMANI HUB WebGuard", s_cover_brand))
    story.append(Paragraph("Web Application Security Assessment Report", s_cover_title))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN, spaceAfter=18))

    meta_rows = [
        [Paragraph("Target Name", s_cell_bold), Paragraph(_escape(scan_meta["target_name"]), s_cell)],
        [Paragraph("Target URL", s_cell_bold), Paragraph(_escape(scan_meta["target_url"]), s_cell)],
        [Paragraph("Assessment ID", s_cell_bold), Paragraph(f"Scan #{scan_meta['id']}", s_cell)],
        [Paragraph("Scan Type", s_cell_bold), Paragraph(scan_meta["scan_type"], s_cell)],
        [Paragraph("Scan Status", s_cell_bold), Paragraph(scan_meta["status"], s_cell)],
        [Paragraph("Started", s_cell_bold), Paragraph(scan_meta["started_at"], s_cell)],
        [Paragraph("Completed", s_cell_bold), Paragraph(scan_meta["completed_at"], s_cell)],
        [Paragraph("Authorization Basis", s_cell_bold), Paragraph(_escape(scan_meta["target_auth_note"]), s_cell)],
        [Paragraph("Report Generated", s_cell_bold), Paragraph(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), s_cell)],
        [Paragraph("Prepared By", s_cell_bold), Paragraph("Developed by Bhimani Hub", s_cell)],
    ]
    meta_tbl = Table(meta_rows, colWidths=[4.8 * cm, usable_w - 4.8 * cm])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(meta_tbl)
    story.append(Spacer(1, 1.0 * cm))

    story.append(Paragraph(
        "<b>AUTHORIZATION DISCLAIMER:</b> This report covers an assessment recorded inside "
        "BHIMANI HUB WebGuard. Security testing must only be performed against systems owned "
        "by the tester or covered by explicit written permission. Unauthorized scanning is illegal.",
        s_disclaimer,
    ))
    story.append(PageBreak())

    # ── EXECUTIVE SUMMARY ──────────────────────────────────────────────────
    story.append(Paragraph("1. Executive Summary", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.75, color=BORDER, spaceAfter=8))

    total = len(findings_data)
    crit_high = counts["Critical"] + counts["High"]
    story.append(Paragraph(
        f"A <b>{_escape(scan_meta['scan_type'])}</b> security assessment (Scan #{scan_meta['id']}) "
        f"was recorded for <b>{_escape(scan_meta['target_name'])}</b> "
        f"({_escape(scan_meta['target_url'])}) with status <b>{_escape(scan_meta['status'])}</b>. "
        f"A total of <b>{total}</b> finding(s) are documented in this report, including "
        f"<b>{crit_high}</b> Critical/High severity finding(s). Automated scanner alerts are "
        f"categorized as potential or informational observations until manually verified.",
        s_body,
    ))

    if scan_meta["error_message"]:
        story.append(Paragraph(
            f"<b>Scanner Note / Error:</b> {_escape(scan_meta['error_message'])}",
            s_disclaimer,
        ))

    # Scanner-by-scanner summary table
    if scan_meta["scanner_summary"]:
        story.append(Paragraph("Scanner Execution Summary", s_h2))
        sc_rows = [[
            Paragraph("<b>Scanner</b>", s_cell_bold),
            Paragraph("<b>Status</b>", s_cell_bold),
            Paragraph("<b>Findings</b>", s_cell_bold),
            Paragraph("<b>Notes</b>", s_cell_bold),
        ]]
        for s_name, s_info in scan_meta["scanner_summary"].items():
            if isinstance(s_info, dict):
                sc_rows.append([
                    Paragraph(_escape(s_name.upper()), s_cell),
                    Paragraph(_escape(str(s_info.get("status", "Unknown"))), s_cell),
                    Paragraph(str(s_info.get("findings", 0)), s_cell),
                    Paragraph(_escape(str(s_info.get("error") or "Completed")), s_cell),
                ])
        sc_tbl = Table(sc_rows, colWidths=[2.8 * cm, 2.8 * cm, 2.2 * cm, usable_w - 7.8 * cm], repeatRows=1)
        sc_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SLATE),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(sc_tbl)
        story.append(Spacer(1, 0.4 * cm))

    # ── SEVERITY SUMMARY ───────────────────────────────────────────────────
    story.append(Paragraph("2. Severity Distribution", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.75, color=BORDER, spaceAfter=8))

    sev_rows = [[
        Paragraph("<b>Severity</b>", s_cell_bold),
        Paragraph("<b>Count</b>", s_cell_bold),
        Paragraph("<b>Share</b>", s_cell_bold),
    ]]
    for sev in order:
        c = counts[sev]
        pct = f"{(c / total * 100):.1f}%" if total else "0.0%"
        hex_c = _color_hex(sev_colors[sev])
        sev_rows.append([
            Paragraph(f'<font color="#{hex_c}"><b>{sev}</b></font>', s_cell),
            Paragraph(str(c), s_cell),
            Paragraph(pct, s_cell),
        ])
    sev_rows.append([
        Paragraph("<b>TOTAL</b>", s_cell_bold),
        Paragraph(f"<b>{total}</b>", s_cell_bold),
        Paragraph("<b>100.0%</b>" if total else "<b>0.0%</b>", s_cell_bold),
    ])

    sev_tbl = Table(sev_rows, colWidths=[6 * cm, 3 * cm, 3 * cm], repeatRows=1)
    sev_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, -1), (-1, -1), LIGHT_BG),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("ALIGN", (1, 0), (-1, -1), "CENTER"),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(sev_tbl)

    if status_counts:
        story.append(Spacer(1, 0.3 * cm))
        st_summary = " | ".join(f"<b>{_escape(k)}:</b> {v}" for k, v in sorted(status_counts.items()))
        story.append(Paragraph(f"Remediation Status Breakdown — {st_summary}", s_small))

    # ── DETAILED FINDINGS ──────────────────────────────────────────────────
    story.append(Spacer(1, 0.5 * cm))
    story.append(Paragraph("3. Detailed Findings &amp; Remediation Guidance", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.75, color=BORDER, spaceAfter=8))

    if not findings_data:
        story.append(Paragraph(
            "No findings were recorded for this scan. Note: zero recorded findings does not "
            "guarantee a system is free of vulnerabilities.",
            s_body,
        ))
    else:
        for idx, f in enumerate(findings_data, start=1):
            sev_hex = _color_hex(sev_colors.get(f["severity"], MUTED))
            story.append(Paragraph(
                f'{idx}. <font color="#{sev_hex}">[{_escape(f["severity"])}]</font> '
                f'{_escape(f["name"])}',
                s_h2,
            ))

            kv_rows = [
                [Paragraph("Classification / Confidence", s_cell_bold),
                 Paragraph(f"{_escape(f['classification'])} / {_escape(f['confidence'])}", s_cell),
                 Paragraph("Scanner Source", s_cell_bold),
                 Paragraph(_escape(f["scanner_source"] or "N/A"), s_cell)],
                [Paragraph("Category / CWE", s_cell_bold),
                 Paragraph(_escape(f"{f['category']} ({f['cwe_id']})" if f["cwe_id"] else f["category"]), s_cell),
                 Paragraph("Remediation Status", s_cell_bold),
                 Paragraph(_escape(f["status"]), s_cell)],
            ]
            if f["affected_url"] or f["parameter"]:
                loc = f["affected_url"] or "—"
                if f["http_method"]:
                    loc = f"{f['http_method']} {loc}"
                if f["parameter"]:
                    loc += f" (param: {f['parameter']})"
                kv_rows.append([
                    Paragraph("Affected Endpoint", s_cell_bold),
                    Paragraph(_escape(loc), s_cell),
                    Paragraph("OWASP Category", s_cell_bold),
                    Paragraph(_escape(f["owasp_category"] or "—"), s_cell),
                ])
            if f["retest_result"]:
                rt = f["retest_result"]
                if f["retest_date"]:
                    rt += f" ({f['retest_date']})"
                kv_rows.append([
                    Paragraph("Retest Verification", s_cell_bold),
                    Paragraph(_escape(rt), s_cell),
                    Paragraph("Evidence Files", s_cell_bold),
                    Paragraph(_escape(", ".join(f["evidence_names"]) if f["evidence_names"] else "None attached"), s_cell),
                ])
            elif f["evidence_names"]:
                kv_rows.append([
                    Paragraph("Evidence Files", s_cell_bold),
                    Paragraph(_escape(", ".join(f["evidence_names"])), s_cell),
                    Paragraph("", s_cell),
                    Paragraph("", s_cell),
                ])

            kv_tbl = Table(
                kv_rows,
                colWidths=[3.5 * cm, (usable_w / 2) - 3.5 * cm, 3.3 * cm, (usable_w / 2) - 3.3 * cm],
            )
            kv_tbl.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (0, -1), LIGHT_BG),
                ("BACKGROUND", (2, 0), (2, -1), LIGHT_BG),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(kv_tbl)

            if f["description"]:
                story.append(Paragraph(f"<b>Description:</b> {_escape(f['description'][:800])}", s_body))
            if f["potential_impact"]:
                story.append(Paragraph(f"<b>Potential Impact:</b> {_escape(f['potential_impact'][:500])}", s_body))
            if f["solution"]:
                story.append(Paragraph(f"<b>Recommendation:</b> {_escape(f['solution'][:700])}", s_body))
            if f["remediation_notes"]:
                story.append(Paragraph(f"<b>Remediation Notes:</b> {_escape(f['remediation_notes'][:400])}", s_body))
            story.append(Spacer(1, 0.35 * cm))

    # ── LIMITATIONS & CONCLUSION ───────────────────────────────────────────
    story.append(Paragraph("4. Methodology, Limitations &amp; Conclusion", s_h1))
    story.append(HRFlowable(width="100%", thickness=0.75, color=BORDER, spaceAfter=8))
    story.append(Paragraph(
        "<b>Limitations:</b> Automated web and port scanners cannot detect every vulnerability "
        "(such as complex business-logic flaws, chained authorization issues, or zero-day bugs). "
        "Passive alerts indicate potential weaknesses and require manual verification in an "
        "authorized test environment. Unsupervised ML clustering groups similar text descriptions "
        "only and does not prove or score vulnerability severity.",
        s_body,
    ))
    story.append(Paragraph(
        "<b>Conclusion:</b> Prioritize remediation of Critical and High findings first, followed "
        "by Medium and Low issues. After implementing fixes, record a verification retest before "
        "marking any finding as Retested or Closed. Repeat assessments regularly as the application evolves.",
        s_body,
    ))

    # ── RUNNING HEADER & FOOTER ────────────────────────────────────────────
    def _decorate_page(canvas, doc_obj):
        canvas.saveState()
        # Header (skip on cover page)
        if doc_obj.page > 1:
            canvas.setStrokeColor(BORDER)
            canvas.setLineWidth(0.5)
            canvas.line(1.8 * cm, A4[1] - 1.5 * cm, A4[0] - 1.8 * cm, A4[1] - 1.5 * cm)
            canvas.setFont("Helvetica-Bold", 7.5)
            canvas.setFillColor(CYAN)
            canvas.drawString(1.8 * cm, A4[1] - 1.3 * cm, "BHIMANI HUB WebGuard")
            canvas.setFont("Helvetica", 7.5)
            canvas.setFillColor(MUTED)
            canvas.drawRightString(
                A4[0] - 1.8 * cm, A4[1] - 1.3 * cm,
                f"Scan #{scan_meta['id']} — {scan_meta['target_name'][:35]}",
            )
        # Footer on every page
        canvas.setStrokeColor(BORDER)
        canvas.setLineWidth(0.5)
        canvas.line(1.8 * cm, 1.45 * cm, A4[0] - 1.8 * cm, 1.45 * cm)
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(MUTED)
        canvas.drawString(1.8 * cm, 1.0 * cm, "Developed by Bhimani Hub  ·  Authorized Assessment Report")
        canvas.drawRightString(A4[0] - 1.8 * cm, 1.0 * cm, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_decorate_page, onLaterPages=_decorate_page)
    return buffer.getvalue()


def _parse_json(raw: str | None) -> dict:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except Exception:
        return {}


def _escape(text: str) -> str:
    return (
        str(text or "")
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _color_hex(color) -> str:
    try:
        return "{:02x}{:02x}{:02x}".format(
            int(color.red * 255),
            int(color.green * 255),
            int(color.blue * 255),
        )
    except Exception:
        return "334155"
