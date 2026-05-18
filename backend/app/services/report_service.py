from __future__ import annotations

import json
from datetime import datetime, timezone
from io import BytesIO
from typing import Any

from app.core.logging import get_logger
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import (
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

logger = get_logger(__name__)


class ReportService:
    @staticmethod
    def generate_summary(analysis: Any) -> dict[str, Any]:
        summary: dict[str, Any] = {
            "report_id": str(analysis.id),
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "analysis": {
                "id": str(analysis.id),
                "status": analysis.status,
                "source_type": analysis.source_type,
                "created_at": analysis.created_at.isoformat() if analysis.created_at else None,
                "completed_at": analysis.completed_at.isoformat() if analysis.completed_at else None,
                "duration_ms": analysis.analysis_duration_ms,
            },
            "risk_assessment": {
                "risk_score": analysis.risk_score,
                "risk_level": analysis.risk_level,
                "confidence_score": analysis.confidence_score,
            },
            "findings_summary": {
                "total": len(analysis.findings),
                "critical": sum(1 for f in analysis.findings if f.severity == "critical"),
                "high": sum(1 for f in analysis.findings if f.severity == "high"),
                "medium": sum(1 for f in analysis.findings if f.severity == "medium"),
                "low": sum(1 for f in analysis.findings if f.severity == "low"),
                "info": sum(1 for f in analysis.findings if f.severity == "info"),
            },
            "ioc_summary": {
                "suspicious_urls": [u.original_url for u in analysis.urls if u.is_suspicious],
                "malicious_domains": list(set(
                    u.domain for u in analysis.urls if u.is_suspicious and u.domain
                )),
            },
        }
        return summary

    @staticmethod
    def generate_json_report(analysis: Any) -> str:
        summary = ReportService.generate_summary(analysis)

        report = {
            **summary,
            "findings": [
                {
                    "category": f.category,
                    "finding_type": f.finding_type,
                    "severity": f.severity,
                    "title": f.title,
                    "description": f.description,
                    "detail": f.detail,
                    "recommendation": f.recommendation,
                    "score_impact": f.score_impact,
                }
                for f in analysis.findings
            ],
            "urls": [
                {
                    "url": u.original_url,
                    "domain": u.domain,
                    "is_suspicious": u.is_suspicious,
                    "risk_score": u.risk_score,
                    "risk_factors": u.risk_factors,
                    "has_punycode": u.has_punycode,
                    "has_homoglyph": u.has_homoglyph,
                    "is_typosquatted": u.is_typosquatted,
                }
                for u in analysis.urls
            ],
            "dns_validations": [
                {
                    "record_type": d.record_type,
                    "domain": d.domain,
                    "status": d.status,
                    "is_valid": d.is_valid,
                    "warnings": d.warnings,
                    "errors": d.errors,
                }
                for d in analysis.dns_validations
            ],
            "email_headers": [
                {
                    "name": h.header_name,
                    "is_suspicious": h.is_suspicious,
                    "anomalies": h.anomalies,
                }
                for h in analysis.email_headers
            ],
        }

        return json.dumps(report, indent=2, default=str)

    @staticmethod
    def generate_pdf_report(analysis: Any) -> bytes:
        buffer = BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter)
        styles = getSampleStyleSheet()
        elements: list[Any] = []

        title_style = ParagraphStyle(
            "Title2", parent=styles["Title"], spaceAfter=6
        )
        heading_style = ParagraphStyle(
            "Heading2", parent=styles["Heading2"], spaceAfter=6, spaceBefore=12
        )
        normal_style = styles["Normal"]

        elements.append(Paragraph("PhishGuard Analyzer Report", title_style))
        elements.append(
            Paragraph(
                f"Report generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
                normal_style,
            )
        )
        elements.append(Spacer(1, 12))

        elements.append(Paragraph("Risk Assessment", heading_style))
        risk_data = [
            ["Metric", "Value"],
            ["Risk Score", f"{analysis.risk_score or 'N/A'}/100"],
            ["Risk Level", analysis.risk_level or "N/A"],
            ["Confidence", f"{analysis.confidence_score or 'N/A'}"],
        ]
        risk_table = Table(risk_data, colWidths=[2 * inch, 3 * inch])
        risk_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e40af")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ])
        )
        elements.append(risk_table)
        elements.append(Spacer(1, 12))

        if analysis.findings:
            elements.append(Paragraph("Findings", heading_style))
            findings_data = [
                ["Severity", "Title", "Category"]
            ]
            for f in analysis.findings:
                findings_data.append([
                    f.severity.capitalize() if f.severity else "Info",
                    f.title or "",
                    f.category or "",
                ])
            findings_table = Table(findings_data, colWidths=[1 * inch, 3 * inch, 1.5 * inch])
            findings_table.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e40af")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ])
            )
            elements.append(findings_table)
            elements.append(Spacer(1, 12))

        if analysis.urls:
            elements.append(Paragraph("URLs Analyzed", heading_style))
            url_data = [["URL", "Domain", "Suspicious", "Score"]]
            for u in analysis.urls:
                url_data.append([
                    u.original_url or "",
                    u.domain or "",
                    "Yes" if u.is_suspicious else "No",
                    f"{u.risk_score or 'N/A'}",
                ])
            url_table = Table(url_data, colWidths=[2.5 * inch, 1.5 * inch, 0.8 * inch, 0.7 * inch])
            url_table.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e40af")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("ALIGN", (0, 0), (-1, -1), "LEFT"),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ])
            )
            elements.append(url_table)
            elements.append(Spacer(1, 12))

        if analysis.dns_validations:
            elements.append(Paragraph("DNS Validations", heading_style))
            dns_data = [["Record", "Domain", "Status"]]
            for d in analysis.dns_validations:
                dns_data.append([
                    d.record_type or "",
                    d.domain or "",
                    d.status or "",
                ])
            dns_table = Table(dns_data, colWidths=[1.5 * inch, 2.5 * inch, 1.5 * inch])
            dns_table.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e40af")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ])
            )
            elements.append(dns_table)
            elements.append(Spacer(1, 12))

        if analysis.email_headers:
            elements.append(Paragraph("Email Headers", heading_style))
            hdr_data = [["Header", "Suspicious"]]
            for h in analysis.email_headers:
                hdr_data.append([
                    h.header_name or "",
                    "Yes" if h.is_suspicious else "No",
                ])
            hdr_table = Table(hdr_data, colWidths=[3 * inch, 1.5 * inch])
            hdr_table.setStyle(
                TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e40af")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ])
            )
            elements.append(hdr_table)

        doc.build(elements)
        buffer.seek(0)
        return buffer.getvalue()
