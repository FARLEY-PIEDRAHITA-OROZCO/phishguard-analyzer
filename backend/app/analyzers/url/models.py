from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class URLFinding:
    category: str = "url"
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
class URLAnalysisResult:
    urls_analyzed: int = 0
    suspicious_count: int = 0
    analyzed_urls: list[dict[str, Any]] = field(default_factory=list)
    findings: list[URLFinding] = field(default_factory=list)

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
            "urls_analyzed": self.urls_analyzed,
            "suspicious_count": self.suspicious_count,
            "analyzed_urls": self.analyzed_urls,
            "findings": [f.to_dict() for f in self.findings],
            "risk_score": self.risk_score,
        }
