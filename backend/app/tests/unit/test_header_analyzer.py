from __future__ import annotations

import pytest

from app.analyzers.header import HeaderAnalyzer


class TestHeaderAnalyzer:
    def test_empty_headers(self):
        analyzer = HeaderAnalyzer({})
        result = analyzer.analyze()
        assert result.issues_count > 0

    def test_spf_fail_detection(self):
        headers = {
            "_auth_results": [
                {"spf": {"result": "fail", "from": "attacker.com"}}
            ],
            "from": "user@legit.com",
            "return-path": "<bounce@legit.com>",
        }
        analyzer = HeaderAnalyzer(headers)
        result = analyzer.analyze()
        spf_findings = [f for f in result.findings if f.finding_type == "spf_fail"]
        assert len(spf_findings) > 0
        assert spf_findings[0].severity == "high"

    def test_dmarc_fail_detection(self):
        headers = {
            "_auth_results": [
                {"dmarc": {"result": "fail", "from": "attacker.com"}}
            ],
            "from": "user@legit.com",
        }
        analyzer = HeaderAnalyzer(headers)
        result = analyzer.analyze()
        dmarc_findings = [f for f in result.findings if f.finding_type == "dmarc_fail"]
        assert len(dmarc_findings) > 0
        assert dmarc_findings[0].severity == "critical"

    def test_all_auth_pass(self):
        headers = {
            "_auth_results": [
                {
                    "spf": {"result": "pass", "from": "legit.com"},
                    "dkim": {"result": "pass", "domain": "legit.com"},
                    "dmarc": {"result": "pass", "from": "legit.com"},
                }
            ],
            "from": "user@legit.com",
            "return-path": "<bounce@legit.com>",
            "message-id": "<abc123@legit.com>",
            "date": "Mon, 01 Jan 2024 12:00:00 +0000",
            "_received_chain": [
                {"from": "mail.legit.com", "by": "mx.legit.com", "date": "Mon, 01 Jan 2024 12:00:00 +0000"}
            ],
        }
        analyzer = HeaderAnalyzer(headers)
        result = analyzer.analyze()
        critical_or_high = [
            f for f in result.findings
            if f.severity in ("critical", "high")
        ]
        assert len(critical_or_high) == 0

    def test_return_path_mismatch(self):
        headers = {
            "from": "user@legit.com",
            "return-path": "<bounce@attacker.com>",
            "_auth_results": [],
        }
        analyzer = HeaderAnalyzer(headers)
        result = analyzer.analyze()
        mismatches = [
            f for f in result.findings
            if f.finding_type == "return_path_mismatch"
        ]
        assert len(mismatches) > 0

    def test_reply_to_mismatch(self):
        headers = {
            "from": "user@legit.com",
            "reply-to": "attacker@evil.com",
            "_auth_results": [],
        }
        analyzer = HeaderAnalyzer(headers)
        result = analyzer.analyze()
        mismatches = [
            f for f in result.findings
            if f.finding_type == "reply_to_domain_mismatch"
        ]
        assert len(mismatches) > 0

    def test_risk_score_calculation(self):
        headers = {
            "_auth_results": [
                {
                    "spf": {"result": "fail", "from": "evil.com"},
                    "dmarc": {"result": "fail", "from": "evil.com"},
                }
            ],
            "from": "user@evil.com",
        }
        analyzer = HeaderAnalyzer(headers)
        result = analyzer.analyze()
        spf_fail = next(
            (f for f in result.findings if f.finding_type == "spf_fail"), None
        )
        if spf_fail:
            spf_fail.score_impact = 20.0
        dmarc_fail = next(
            (f for f in result.findings if f.finding_type == "dmarc_fail"), None
        )
        if dmarc_fail:
            dmarc_fail.score_impact = 30.0
        score = result.risk_score
        assert score > 0


class TestHeaderAnalyzerEdgeCases:
    def test_missing_from_header(self):
        analyzer = HeaderAnalyzer({})
        result = analyzer.analyze()
        missing_from = [f for f in result.findings if f.finding_type == "missing_from"]
        assert len(missing_from) > 0

    def test_no_received_headers(self):
        headers = {
            "from": "user@test.com",
            "_auth_results": [],
        }
        analyzer = HeaderAnalyzer(headers)
        result = analyzer.analyze()
        no_received = [f for f in result.findings if f.finding_type == "no_received_headers"]
        assert len(no_received) > 0
