from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING, List, Optional

from sqlalchemy import DateTime, Float, ForeignKey, Integer, String, Text, JSON
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, SoftDeleteMixin, TimestampMixin, UUIDMixin

if TYPE_CHECKING:
    pass


class Analysis(Base, UUIDMixin, TimestampMixin, SoftDeleteMixin):
    __tablename__ = "analyses"

    status: Mapped[str] = mapped_column(
        String(50), default="pending", nullable=False, index=True
    )
    source_type: Mapped[str] = mapped_column(
        String(50), nullable=False, comment="eml, raw_headers, text"
    )
    original_filename: Mapped[str | None] = mapped_column(String(500), nullable=True)
    file_path: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    raw_content: Mapped[str | None] = mapped_column(Text, nullable=True)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_level: Mapped[str | None] = mapped_column(
        String(20), nullable=True, comment="safe, low, medium, high, critical"
    )
    confidence_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    summary: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    meta: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    analysis_duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    version: Mapped[str] = mapped_column(String(20), default="1.0", nullable=False)

    findings: Mapped[List[Finding]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", lazy="selectin"
    )
    urls: Mapped[List[AnalyzedURL]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", lazy="selectin"
    )
    dns_validations: Mapped[List[DNSValidation]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", lazy="selectin"
    )
    threat_intel: Mapped[List[ThreatIntelResult]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", lazy="selectin"
    )
    email_headers: Mapped[List[EmailHeader]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", lazy="selectin"
    )


class Finding(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "findings"

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False
    )
    category: Mapped[str] = mapped_column(
        String(100), nullable=False, index=True, comment="header, url, dns, attachment, threat_intel"
    )
    finding_type: Mapped[str] = mapped_column(
        String(200), nullable=False, comment="spf_fail, punycode_url, etc."
    )
    severity: Mapped[str] = mapped_column(
        String(20), nullable=False, comment="info, low, medium, high, critical"
    )
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    recommendation: Mapped[str | None] = mapped_column(Text, nullable=True)
    score_impact: Mapped[float | None] = mapped_column(Float, nullable=True)
    source: Mapped[str | None] = mapped_column(String(200), nullable=True)
    is_ioc: Mapped[bool] = mapped_column(default=False)

    analysis: Mapped[Analysis] = relationship(back_populates="findings")
    feedback: Mapped[FindingFeedback | None] = relationship(
        back_populates="finding", uselist=False, cascade="all, delete-orphan"
    )


class FindingFeedback(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "finding_feedback"

    finding_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    is_positive: Mapped[bool] = mapped_column(nullable=False)

    finding: Mapped[Finding] = relationship(back_populates="feedback")


class AnalyzedURL(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "analyzed_urls"

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False
    )
    original_url: Mapped[str] = mapped_column(Text, nullable=False)
    normalized_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    domain: Mapped[str | None] = mapped_column(String(500), nullable=True, index=True)
    tld: Mapped[str | None] = mapped_column(String(100), nullable=True)
    registered_domain: Mapped[str | None] = mapped_column(String(500), nullable=True)
    is_suspicious: Mapped[bool] = mapped_column(default=False)
    risk_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    risk_factors: Mapped[list | None] = mapped_column(JSON, nullable=True)
    redirect_chain: Mapped[list | None] = mapped_column(JSON, nullable=True)
    resolved_ip: Mapped[str | None] = mapped_column(String(100), nullable=True)
    resolved_asn: Mapped[str | None] = mapped_column(String(200), nullable=True)
    is_shortened: Mapped[bool] = mapped_column(default=False)
    has_punycode: Mapped[bool] = mapped_column(default=False)
    has_homoglyph: Mapped[bool] = mapped_column(default=False)
    is_typosquatted: Mapped[bool] = mapped_column(default=False)
    threat_type: Mapped[str | None] = mapped_column(String(100), nullable=True)
    isioc: Mapped[bool] = mapped_column(default=False)

    analysis: Mapped[Analysis] = relationship(back_populates="urls")


class DNSValidation(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "dns_validations"

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False
    )
    record_type: Mapped[str] = mapped_column(
        String(20), nullable=False, comment="SPF, DKIM, DMARC, MX, PTR"
    )
    domain: Mapped[str] = mapped_column(String(500), nullable=False)
    selector: Mapped[str | None] = mapped_column(String(200), nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), nullable=False, comment="pass, fail, error, not_found"
    )
    raw_records: Mapped[list | None] = mapped_column(JSON, nullable=True)
    parsed_result: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    is_valid: Mapped[bool] = mapped_column(default=False)
    warnings: Mapped[list | None] = mapped_column(JSON, nullable=True)
    errors: Mapped[list | None] = mapped_column(JSON, nullable=True)
    response_time_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    detail: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    analysis: Mapped[Analysis] = relationship(back_populates="dns_validations")


class ThreatIntelResult(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "threat_intel_results"

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False
    )
    source: Mapped[str] = mapped_column(
        String(100), nullable=False, comment="virustotal, abuseipdb, etc."
    )
    indicator_type: Mapped[str] = mapped_column(
        String(50), nullable=False, comment="ip, domain, url, hash"
    )
    indicator: Mapped[str] = mapped_column(String(1000), nullable=False)
    is_malicious: Mapped[bool] = mapped_column(default=False)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    severity: Mapped[str | None] = mapped_column(String(20), nullable=True)
    raw_response: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    normalized_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    response_time_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)

    analysis: Mapped[Analysis] = relationship(back_populates="threat_intel")


class EmailHeader(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "email_headers"

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False
    )
    header_name: Mapped[str] = mapped_column(String(200), nullable=False)
    header_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    decoded_value: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_suspicious: Mapped[bool] = mapped_column(default=False)
    anomalies: Mapped[list | None] = mapped_column(JSON, nullable=True)
    analysis_result: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    analysis: Mapped[Analysis] = relationship(back_populates="email_headers")


class AuditLog(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "audit_logs"

    action: Mapped[str] = mapped_column(
        String(100), nullable=False, index=True, comment="analysis.created, etc."
    )
    entity_type: Mapped[str] = mapped_column(String(50), nullable=True)
    entity_id: Mapped[str | None] = mapped_column(String(100), nullable=True)
    actor: Mapped[str | None] = mapped_column(String(200), nullable=True)
    actor_ip: Mapped[str | None] = mapped_column(String(50), nullable=True)
    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    severity: Mapped[str] = mapped_column(String(20), default="info")
    outcome: Mapped[str] = mapped_column(
        String(20), default="success", comment="success, failure"
    )
