from __future__ import annotations

from typing import Any

from app.core.logging import get_logger

logger = get_logger(__name__)

SUSPICIOUS_EXTENSIONS: set[str] = {
    ".exe", ".bat", ".cmd", ".com", ".msi", ".scr", ".ps1",
    ".vbs", ".vbe", ".js", ".jar", ".wsf", ".hta", ".cpl",
    ".docm", ".xlsm", ".pptm", ".mso",
}

SUSPICIOUS_MIME_TYPES: set[str] = {
    "application/x-msdownload",
    "application/x-msdos-program",
    "application/x-msi",
    "application/vnd.ms-htmlhelp",
    "application/x-java-applet",
}


class AttachmentAnalyzer:
    def __init__(self, attachments: list[dict[str, Any]]) -> None:
        self.attachments = attachments
        self.findings: list[dict[str, Any]] = []

    def analyze(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "total_attachments": len(self.attachments),
            "suspicious_count": 0,
            "attachments": [],
            "findings": [],
        }

        for attachment in self.attachments:
            analysis = self._analyze_attachment(attachment)
            result["attachments"].append(analysis)

            if analysis.get("is_suspicious"):
                result["suspicious_count"] += 1

        result["findings"] = self.findings
        return result

    def _analyze_attachment(self, attachment: dict[str, Any]) -> dict[str, Any]:
        analysis: dict[str, Any] = {
            "filename": attachment.get("filename", "unknown"),
            "content_type": attachment.get("content_type", ""),
            "size": attachment.get("size", 0),
            "is_suspicious": False,
            "risk_factors": [],
        }

        filename = analysis["filename"].lower()
        ext = f".{filename.split('.')[-1]}" if "." in filename else ""

        if ext in SUSPICIOUS_EXTENSIONS:
            analysis["is_suspicious"] = True
            analysis["risk_factors"].append(f"suspicious_extension_{ext[1:]}")
            self._add_finding(
                "suspicious_attachment_extension",
                "high",
                f"Suspicious attachment extension: {ext}",
                f"File {analysis['filename']} has a potentially dangerous extension",
            )

        content_type = analysis["content_type"]
        if content_type in SUSPICIOUS_MIME_TYPES:
            analysis["is_suspicious"] = True
            analysis["risk_factors"].append("suspicious_mime_type")

        ext_mime_mismatch = self._check_mime_extension_mismatch(ext, content_type)
        if ext_mime_mismatch:
            analysis["is_suspicious"] = True
            analysis["risk_factors"].append("mime_extension_mismatch")

        size = analysis["size"]
        if size == 0:
            analysis["risk_factors"].append("empty_file")
        elif size > 10 * 1024 * 1024:
            analysis["risk_factors"].append("large_file")

        if analysis["is_suspicious"]:
            self._add_finding(
                "suspicious_attachment",
                "high" if ext in SUSPICIOUS_EXTENSIONS else "medium",
                f"Suspicious attachment: {analysis['filename']}",
                None,
                analysis,
                "Do not open suspicious attachments. Verify with the sender.",
            )

        return analysis

    def _check_mime_extension_mismatch(self, ext: str, mime: str) -> bool:
        mapping: dict[str, str] = {
            ".pdf": "application/pdf",
            ".doc": "application/msword",
            ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            ".xls": "application/vnd.ms-excel",
            ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            ".zip": "application/zip",
            ".rar": "application/vnd.rar",
        }
        expected = mapping.get(ext)
        if expected and mime and expected != mime:
            if ext != ".txt":
                return True
        return False

    def _add_finding(
        self,
        finding_type: str,
        severity: str,
        title: str,
        description: str | None = None,
        detail: dict[str, Any] | None = None,
        recommendation: str | None = None,
    ) -> None:
        self.findings.append({
            "category": "attachment",
            "finding_type": finding_type,
            "severity": severity,
            "title": title,
            "description": description,
            "detail": detail,
            "recommendation": recommendation,
        })
