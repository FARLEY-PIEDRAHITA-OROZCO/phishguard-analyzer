from __future__ import annotations

import pytest

from app.scoring import ScoringEngine


class TestScoringEngine:
    def setup_method(self):
        self.engine = ScoringEngine()

    def test_empty_findings(self):
        result = self.engine.calculate_score([])
        assert result["risk_score"] == 0.0
        assert result["risk_level"] == "safe"
        assert result["confidence_score"] == 1.0

    def test_critical_finding(self):
        findings = [
            {
                "finding_type": "dmarc_fail",
                "title": "DMARC Failure",
                "severity": "critical",
            }
        ]
        result = self.engine.calculate_score(findings)
        assert result["risk_score"] >= 30
        assert result["risk_level"] in ("medium", "high", "critical")

    def test_high_risk_accumulation(self):
        findings = [
            {
                "finding_type": "spf_fail",
                "title": "SPF Failure",
                "severity": "high",
            },
            {
                "finding_type": "dmarc_fail",
                "title": "DMARC Failure",
                "severity": "critical",
            },
            {
                "finding_type": "punycode_url",
                "title": "Punycode URL",
                "severity": "high",
            },
        ]
        result = self.engine.calculate_score(findings)
        assert result["risk_score"] >= 50
        assert result["risk_level"] in ("high", "critical")

    def test_severity_weights(self):
        engine = ScoringEngine()
        engine.update_weight("spf_fail", 50.0)
        findings = [
            {
                "finding_type": "spf_fail",
                "title": "SPF Failure",
                "severity": "high",
            }
        ]
        result = engine.calculate_score(findings)
        # Should use custom weight
        assert result["risk_score"] > 0

    def test_risk_level_thresholds(self):
        test_cases = [
            (0, "safe"),
            (10, "low"),
            (25, "medium"),
            (50, "high"),
            (80, "critical"),
        ]
        for score, expected_level in test_cases:
            engine = ScoringEngine()
            engine.update_weight("threshold_test", float(score))
            findings = [
                {
                    "finding_type": "threshold_test",
                    "title": f"Score {score}",
                    "severity": "info",
                }
            ]
            result = engine.calculate_score(findings)
            assert result["risk_score"] == float(score), (
                f"Score {score}: expected risk_score={score}, got {result['risk_score']}"
            )
            assert result["risk_level"] == expected_level, (
                f"Score {score}: expected {expected_level}, got {result['risk_level']}"
            )

    def test_score_breakdown(self):
        findings = [
            {
                "finding_type": "spf_fail",
                "title": "SPF Failure",
                "severity": "high",
            }
        ]
        result = self.engine.calculate_score(findings)
        assert "score_breakdown" in result
        assert len(result["score_breakdown"]) > 0
        breakdown = result["score_breakdown"][0]
        assert breakdown["finding_type"] == "spf_fail"
        assert "impact" in breakdown
        assert "confidence" in breakdown
