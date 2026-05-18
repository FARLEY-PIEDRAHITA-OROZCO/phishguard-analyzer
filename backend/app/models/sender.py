from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Integer, String, Text, JSON
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDMixin


class KnownSender(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "known_senders"

    email: Mapped[str] = mapped_column(
        String(320), nullable=False, index=True, unique=True
    )
    display_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    source: Mapped[str] = mapped_column(
        String(20), nullable=False, default="manual",
        comment="manual, auto_learned, imported"
    )
    is_verified: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class BlockedSender(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "blocked_senders"

    email: Mapped[str | None] = mapped_column(String(320), nullable=True, index=True)
    domain: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    pattern_type: Mapped[str] = mapped_column(
        String(20), nullable=False, default="exact",
        comment="exact, domain, wildcard"
    )
    reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
    reported_by: Mapped[str | None] = mapped_column(String(200), nullable=True)
    source: Mapped[str] = mapped_column(
        String(20), nullable=False, default="manual",
        comment="manual, threat_intel, community, imported"
    )
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class DomainReputation(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "domain_reputation"

    domain: Mapped[str] = mapped_column(
        String(255), nullable=False, unique=True, index=True
    )
    first_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_seen: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    total_emails: Mapped[int] = mapped_column(Integer, default=0)
    suspicious_count: Mapped[int] = mapped_column(Integer, default=0)
    malicious_count: Mapped[int] = mapped_column(Integer, default=0)
    reputation_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    category: Mapped[str] = mapped_column(
        String(20), nullable=False, default="unknown",
        comment="unknown, known_good, suspicious, malicious"
    )
    last_whois_lookup: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    whois_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)


class SenderHistory(Base, UUIDMixin, TimestampMixin):
    __tablename__ = "sender_history"

    analysis_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("analyses.id", ondelete="CASCADE"), nullable=False, index=True
    )
    sender_email: Mapped[str] = mapped_column(
        String(320), nullable=False, index=True
    )
    sender_domain: Mapped[str] = mapped_column(
        String(255), nullable=False, index=True
    )
    sender_name: Mapped[str | None] = mapped_column(String(200), nullable=True)
    is_first_contact: Mapped[bool] = mapped_column(Boolean, default=False)
    verdict: Mapped[str] = mapped_column(
        String(20), nullable=False, default="unknown",
        comment="safe, suspicious, malicious, unknown"
    )
    matched_rules: Mapped[list | None] = mapped_column(JSON, nullable=True)
