from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field


class KnownSenderCreate(BaseModel):
    email: str = Field(..., max_length=320)
    display_name: str | None = Field(None, max_length=200)
    notes: str | None = None


class KnownSenderResponse(BaseModel):
    id: UUID
    email: str
    display_name: str | None = None
    domain: str
    source: str
    is_verified: bool = False
    notes: str | None = None
    confirmed_at: datetime | None = None
    created_at: datetime | None = None


class BlockedSenderCreate(BaseModel):
    email: str | None = Field(None, max_length=320)
    domain: str | None = Field(None, max_length=255)
    pattern_type: str = Field(default="exact", pattern=r"^(exact|domain|wildcard)$")
    reason: str | None = Field(None, max_length=500)
    source: str = Field(default="manual", pattern=r"^(manual|threat_intel|community|imported)$")
    expires_at: datetime | None = None


class BlockedSenderResponse(BaseModel):
    id: UUID
    email: str | None = None
    domain: str | None = None
    pattern_type: str
    reason: str | None = None
    reported_by: str | None = None
    source: str
    is_active: bool = True
    expires_at: datetime | None = None
    created_at: datetime | None = None


class SenderReputationResponse(BaseModel):
    email: str
    domain: str
    is_known_sender: bool = False
    known_sender_verified: bool = False
    is_blocked: bool = False
    block_reason: str | None = None
    block_source: str | None = None
    domain_reputation: str = "unknown"
    domain_reputation_score: float | None = None
    first_contact: bool = True
    risk_score: float = 0.0
    risk_level: str = "unknown"
    matched_rules: list[str] = []


class SenderHistoryResponse(BaseModel):
    id: UUID
    analysis_id: UUID
    sender_email: str
    sender_domain: str
    sender_name: str | None = None
    is_first_contact: bool = False
    verdict: str
    matched_rules: list[str] | None = None
    created_at: datetime | None = None


class DomainReputationResponse(BaseModel):
    id: UUID
    domain: str
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    total_emails: int = 0
    suspicious_count: int = 0
    malicious_count: int = 0
    reputation_score: float | None = None
    category: str = "unknown"


class SenderAnalysisResult(BaseModel):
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
    findings: list[dict[str, Any]] = []
    domain_age_days: float | None = None
    impersonation_risk: bool = False
    typosquat_risk: bool = False
