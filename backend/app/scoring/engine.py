from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from app.core.logging import get_logger

logger = get_logger(__name__)

DEFAULT_WEIGHTS: dict[str, float] = {
    "spf_fail": 20.0,
    "spf_softfail": 10.0,
    "spf_neutral": 5.0,
    "spf_none": 8.0,
    "dkim_fail": 20.0,
    "dkim_no_result": 5.0,
    "dmarc_fail": 30.0,
    "dmarc_reject": 5.0,
    "missing_from": 35.0,
    "return_path_mismatch": 15.0,
    "reply_to_domain_mismatch": 15.0,
    "missing_message_id": 5.0,
    "message_id_domain_mismatch": 8.0,
    "missing_date": 5.0,
    "date_in_future": 8.0,
    "punycode_url": 15.0,
    "homoglyph_detected": 20.0,
    "typosquatting_detected": 15.0,
    "suspicious_tld": 15.0,
    "suspicious_file_extension": 20.0,
    "ip_address_url": 10.0,
    "shortened_url": 3.0,
    "url_contains_at": 20.0,
    "spf_record_missing": 10.0,
    "dkim_record_missing": 8.0,
    "dmarc_record_missing": 10.0,
    "dmarc_policy_none": 8.0,
    "mx_record_missing": 8.0,
    "known_malicious_ip": 40.0,
    "known_malicious_domain": 35.0,
    "known_malicious_url": 30.0,
    "suspicious_tld_domain": 15.0,
    "display_name_mismatch": 3.0,
    "known_provider_spoof": 8.0,
    "no_received_headers": 20.0,
    "received_chain_loop": 8.0,
    "empty_return_path": 8.0,
    "private_ip_relay": 5.0,
    "html_content": 2.0,
    "date_inconsistency": 5.0,
    "date_too_old": 3.0,
    "encoded_redirect": 10.0,
    "sensitive_param_in_url": 5.0,
    "excessively_long_url": 3.0,
    "long_received_chain": 2.0,
    "multipart_mixed": 1.0,
    "missing_spf_result": 5.0,
    "dkim_missing": 3.0,
    "spf_pass": -10.0,
    "dkim_pass": -10.0,
    "dmarc_pass": -15.0,
    "sender_in_blocklist": 40.0,
    "sender_impersonation": 30.0,
    "sender_domain_typosquat": 25.0,
    "sender_domain_malicious": 35.0,
    "sender_domain_suspicious": 15.0,
    "sender_domain_age_young": 10.0,
    "sender_domain_age_very_young": 15.0,
    "sender_first_contact": 5.0,
    "sender_not_in_contacts": 5.0,
    "sender_in_contacts": -5.0,
    "suspicious_attachment": 15.0,
    "suspicious_attachment_extension": 20.0,
    "suspicious_mime_type": 10.0,
    "mime_extension_mismatch": 8.0,
    "empty_file": 3.0,
    "large_file": 2.0,
}

CONFIDENCE_WEIGHTS: dict[str, float] = {
    "spf_fail": 0.8,
    "dkim_fail": 0.85,
    "dmarc_fail": 0.9,
    "missing_from": 0.95,
    "punycode_url": 0.75,
    "homoglyph_detected": 0.8,
    "typosquatting_detected": 0.7,
    "known_malicious_ip": 0.95,
    "known_malicious_url": 0.9,
    "known_malicious_domain": 0.9,
    "suspicious_file_extension": 0.6,
    "sender_in_blocklist": 0.95,
    "sender_impersonation": 0.85,
    "sender_domain_typosquat": 0.7,
    "sender_domain_malicious": 0.9,
    "sender_domain_suspicious": 0.7,
}


class ScoringEngine:
    def __init__(self, weights: dict[str, float] | None = None) -> None:
        self.weights = weights or DEFAULT_WEIGHTS.copy()

    def calculate_score(
        self, findings: list[dict[str, Any]]
    ) -> dict[str, Any]:
        if not findings:
            return {
                "risk_score": 0.0,
                "risk_level": "safe",
                "confidence_score": 1.0,
                "score_breakdown": [],
                "total_findings": 0,
            }

        score_breakdown: list[dict[str, Any]] = []
        total_score = 0.0
        confidence_scores: list[float] = []

        for finding in findings:
            finding_type = finding.get("finding_type", "")
            severity = finding.get("severity", "info")

            weight = self.weights.get(finding_type, 0.0)
            base_score = self._severity_base_score(severity)

            impact = weight if weight != 0 else base_score
            impact = max(impact, 0.0)

            total_score += impact

            confidence = CONFIDENCE_WEIGHTS.get(finding_type, 0.5)
            if finding_type in CONFIDENCE_WEIGHTS:
                confidence_scores.append(confidence)

            score_breakdown.append({
                "finding_type": finding_type,
                "title": finding.get("title", ""),
                "severity": severity,
                "weight": weight,
                "base_severity_score": base_score,
                "impact": impact,
                "confidence": confidence,
            })

        final_score = min(max(total_score, 0.0), 100.0)

        avg_confidence = (
            sum(confidence_scores) / len(confidence_scores)
            if confidence_scores
            else 0.5
        )

        risk_level = self._determine_risk_level(final_score)

        return {
            "risk_score": round(final_score, 1),
            "risk_level": risk_level,
            "confidence_score": round(avg_confidence, 2),
            "score_breakdown": score_breakdown,
            "total_findings": len(findings),
        }

    def _severity_base_score(self, severity: str) -> float:
        base_scores = {
            "critical": 40.0,
            "high": 20.0,
            "medium": 10.0,
            "low": 3.0,
            "info": 0.0,
        }
        return base_scores.get(severity, 0.0)

    def _determine_risk_level(self, score: float) -> str:
        if score >= 80:
            return "critical"
        elif score >= 50:
            return "high"
        elif score >= 25:
            return "medium"
        elif score >= 10:
            return "low"
        else:
            return "safe"

    def load_custom_weights(self, weights_path: str | Path) -> None:
        path = Path(weights_path)
        if path.exists():
            with open(path) as f:
                custom = json.load(f)
                self.weights.update(custom)
            logger.info(f"Loaded custom scoring weights from {weights_path}")
        else:
            logger.warning(f"Weights file not found: {weights_path}. Using defaults.")

    def update_weight(self, finding_type: str, weight: float) -> None:
        self.weights[finding_type] = weight
        logger.info(f"Updated weight for {finding_type}: {weight}")
