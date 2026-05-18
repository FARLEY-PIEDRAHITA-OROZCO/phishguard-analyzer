from __future__ import annotations

import pytest

from app.analyzers.attachment import AttachmentAnalyzer


class TestAttachmentAnalyzer:
    def test_no_attachments(self):
        analyzer = AttachmentAnalyzer([])
        result = analyzer.analyze()
        assert result["total_attachments"] == 0
        assert result["suspicious_count"] == 0
        assert result["findings"] == []

    def test_benign_attachment(self):
        attachments = [
            {"filename": "document.pdf", "content_type": "application/pdf", "size": 1024}
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        assert result["total_attachments"] == 1
        assert result["suspicious_count"] == 0
        assert result["findings"] == []

    def test_suspicious_extension_exe(self):
        attachments = [
            {"filename": "setup.exe", "content_type": "application/octet-stream", "size": 50000}
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        assert result["suspicious_count"] == 1
        assert result["attachments"][0]["is_suspicious"] is True
        findings_types = [f["finding_type"] for f in result["findings"]]
        assert "suspicious_attachment_extension" in findings_types

    def test_suspicious_extension_scr(self):
        attachments = [
            {"filename": "screensaver.scr", "content_type": "application/x-msdownload", "size": 100000}
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        assert result["suspicious_count"] == 1
        assert "suspicious_mime_type" in result["attachments"][0]["risk_factors"]

    def test_mime_extension_mismatch(self):
        attachments = [
            {"filename": "invoice.pdf", "content_type": "application/x-msdownload", "size": 2048}
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        risk_factors = result["attachments"][0]["risk_factors"]
        assert "mime_extension_mismatch" in risk_factors

    def test_empty_file_detected(self):
        attachments = [
            {"filename": "readme.txt", "content_type": "text/plain", "size": 0}
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        risk_factors = result["attachments"][0]["risk_factors"]
        assert "empty_file" in risk_factors

    def test_large_file_detected(self):
        attachments = [
            {"filename": "bigfile.zip", "content_type": "application/zip", "size": 15 * 1024 * 1024}
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        risk_factors = result["attachments"][0]["risk_factors"]
        assert "large_file" in risk_factors

    def test_multiple_attachments_mixed(self):
        attachments = [
            {"filename": "document.pdf", "content_type": "application/pdf", "size": 1024},
            {"filename": "invoice.exe", "content_type": "application/octet-stream", "size": 50000},
            {"filename": "photo.jpg", "content_type": "image/jpeg", "size": 300000},
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        assert result["total_attachments"] == 3
        assert result["suspicious_count"] == 1
        suspicious = [a for a in result["attachments"] if a["is_suspicious"]]
        assert len(suspicious) == 1
        assert suspicious[0]["filename"] == "invoice.exe"

    def test_extension_case_insensitivity(self):
        attachments = [
            {"filename": "malware.EXE", "content_type": "application/octet-stream", "size": 1000}
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        assert result["suspicious_count"] == 1

    def test_suspicious_attachment_adds_high_severity_finding(self):
        attachments = [
            {"filename": "script.ps1", "content_type": "text/plain", "size": 500}
        ]
        analyzer = AttachmentAnalyzer(attachments)
        result = analyzer.analyze()
        findings = result["findings"]
        suspicious_findings = [f for f in findings if f["finding_type"] == "suspicious_attachment"]
        assert len(suspicious_findings) == 1
        assert suspicious_findings[0]["severity"] == "high"
