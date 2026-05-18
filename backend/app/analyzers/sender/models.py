from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class SenderFinding:
    finding_type: str
    severity: str
    title: str
    description: str | None = None
    detail: dict[str, Any] | None = None
    recommendation: str | None = None
    score_impact: float | None = None


@dataclass
class SenderAnalysisResult:
    sender_email: str | None = None
    sender_name: str | None = None
    sender_domain: str | None = None
    reply_to: str | None = None
    return_path: str | None = None
    is_known_sender: bool = False
    is_blocked: bool = False
    is_first_contact: bool = False
    domain_category: str = "unknown"
    domain_reputation_score: float | None = None
    risk_score: float = 0.0
    risk_level: str = "unknown"
    findings: list[SenderFinding] = field(default_factory=list)
    domain_age_days: float | None = None
    impersonation_risk: bool = False
    typosquat_risk: bool = False
