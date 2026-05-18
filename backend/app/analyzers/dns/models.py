from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class DNSValidationFinding:
    category: str = "dns"
    finding_type: str = ""
    severity: str = "info"
    title: str = ""
    description: str | None = None
    detail: dict[str, Any] | None = None
    recommendation: str | None = None
    score_impact: float | None = None
    is_ioc: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "finding_type": self.finding_type,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "score_impact": self.score_impact,
            "is_ioc": self.is_ioc,
        }


@dataclass
class DNSValidationResult:
    domain: str = ""
    results: dict[str, dict[str, Any]] = field(default_factory=dict)
    findings: list[DNSValidationFinding] = field(default_factory=list)

    @property
    def risk_score(self) -> float:
        severity_weights = {
            "critical": 40,
            "high": 20,
            "medium": 10,
            "low": 3,
            "info": 0,
        }
        score = sum(
            severity_weights.get(f.severity, 0) for f in self.findings
        )
        return min(score, 100)

    def to_dict(self) -> dict[str, Any]:
        return {
            "domain": self.domain,
            "results": self.results,
            "findings": [f.to_dict() for f in self.findings],
            "risk_score": self.risk_score,
        }
