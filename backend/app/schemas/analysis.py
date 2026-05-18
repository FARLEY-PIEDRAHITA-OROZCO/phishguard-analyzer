from __future__ import annotations

from datetime import datetime
from typing import Any, List, Optional
from uuid import UUID

from pydantic import BaseModel, Field


class FindingFeedbackResponse(BaseModel):
    id: UUID
    is_positive: bool
    created_at: datetime | None = None


class FindingFeedbackCreate(BaseModel):
    is_positive: bool


class FindingResponse(BaseModel):
    id: UUID
    category: str
    finding_type: str
    severity: str
    title: str
    description: str | None = None
    detail: dict[str, Any] | None = None
    recommendation: str | None = None
    score_impact: float | None = None
    source: str | None = None
    is_ioc: bool = False
    created_at: datetime | None = None
    feedback: FindingFeedbackResponse | None = None


class URLResponse(BaseModel):
    id: UUID
    original_url: str
    normalized_url: str | None = None
    domain: str | None = None
    tld: str | None = None
    registered_domain: str | None = None
    is_suspicious: bool = False
    risk_score: float | None = None
    risk_factors: list[str] | None = None
    redirect_chain: list[str] | None = None
    resolved_ip: str | None = None
    is_shortened: bool = False
    has_punycode: bool = False
    has_homoglyph: bool = False
    is_typosquatted: bool = False
    threat_type: str | None = None
    isioc: bool = False


class DNSValidationResponse(BaseModel):
    id: UUID
    record_type: str
    domain: str
    selector: str | None = None
    status: str
    raw_records: list[str] | None = None
    parsed_result: dict[str, Any] | None = None
    is_valid: bool = False
    warnings: list[str] | None = None
    errors: list[str] | None = None
    response_time_ms: int | None = None
    detail: dict[str, Any] | None = None


class ThreatIntelResponse(BaseModel):
    id: UUID
    source: str
    indicator_type: str
    indicator: str
    is_malicious: bool = False
    confidence: float | None = None
    severity: str | None = None
    raw_response: dict[str, Any] | None = None
    normalized_data: dict[str, Any] | None = None
    error: str | None = None
    response_time_ms: int | None = None


class EmailHeaderResponse(BaseModel):
    id: UUID
    header_name: str
    header_value: str | None = None
    decoded_value: str | None = None
    is_suspicious: bool = False
    anomalies: list[str] | None = None
    analysis_result: dict[str, Any] | None = None


class AnalysisResponse(BaseModel):
    id: UUID
    status: str
    source_type: str
    original_filename: str | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    confidence_score: float | None = None
    summary: dict[str, Any] | None = None
    error_message: str | None = None
    created_at: datetime | None = None
    completed_at: datetime | None = None
    analysis_duration_ms: int | None = None
    findings: list[FindingResponse] = []
    urls: list[URLResponse] = []
    dns_validations: list[DNSValidationResponse] = []
    threat_intel: list[ThreatIntelResponse] = []
    email_headers: list[EmailHeaderResponse] = []


class AnalysisListResponse(BaseModel):
    id: UUID
    status: str
    source_type: str
    original_filename: str | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    created_at: datetime | None = None
    summary: dict[str, Any] | None = None


class AnalysisCreateResponse(BaseModel):
    id: UUID
    status: str
    message: str = "Analysis created successfully"
