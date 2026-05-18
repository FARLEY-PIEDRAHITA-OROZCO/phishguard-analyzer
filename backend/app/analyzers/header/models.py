from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class HeaderFinding:
    category: str = "header"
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
class HeaderAnalysisResult:
    findings: list[HeaderFinding] = field(default_factory=list)
    issues_count: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    info_count: int = 0
    is_suspicious: bool = False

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
            "findings": [f.to_dict() for f in self.findings],
            "issues_count": self.issues_count,
            "critical_count": self.critical_count,
            "high_count": self.high_count,
            "medium_count": self.medium_count,
            "low_count": self.low_count,
            "info_count": self.info_count,
            "is_suspicious": self.is_suspicious,
            "risk_score": self.risk_score,
        }
