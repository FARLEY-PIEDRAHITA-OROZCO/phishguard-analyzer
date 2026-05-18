from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.analyzers.sender import SenderAnalyzer
from app.models.sender import BlockedSender, KnownSender, SenderHistory
from app.repositories.sender_repository import (
    BlockedSenderRepository,
    DomainReputationRepository,
    KnownSenderRepository,
    SenderHistoryRepository,
)
from app.schemas.sender import SenderReputationResponse


class SenderService:
    def __init__(self, db: AsyncSession) -> None:
        self.db = db
        self.known_repo = KnownSenderRepository(db)
        self.blocked_repo = BlockedSenderRepository(db)
        self.domain_repo = DomainReputationRepository(db)
        self.history_repo = SenderHistoryRepository(db)

    async def analyze_sender(
        self,
        parsed_data: dict[str, Any],
        analysis_id: Any,
    ) -> SenderAnalyzer:
        from app.analyzers.sender import SenderAnalyzer

        sender_email = self._extract_email(parsed_data)
        sender_domain = sender_email.split("@")[1] if sender_email and "@" in sender_email else ""

        known_senders = await self.known_repo.get_by_email_or_domain(sender_email, sender_domain)
        blocked_senders = await self.blocked_repo.find_active_by_email_or_domain(sender_email, sender_domain)
        domain_rep = await self.domain_repo.get_by_domain(sender_domain)
        history_count = await self.history_repo.count_by_email(sender_email)

        analyzer = SenderAnalyzer(
            parsed_data=parsed_data,
            known_senders=known_senders,
            blocked_senders=blocked_senders,
            domain_rep=domain_rep,
            sender_history_count=history_count,
        )

        result = analyzer.analyze()

        await self._record_history(analysis_id, analyzer)
        if sender_domain:
            await self._update_domain_reputation(sender_domain, analyzer)

        return analyzer

    async def _record_history(
        self, analysis_id: Any, analyzer: SenderAnalyzer
    ) -> None:
        if not analyzer.result.sender_email:
            return

        matched_rules = [f.finding_type for f in analyzer.findings]

        history = SenderHistory(
            analysis_id=analysis_id,
            sender_email=analyzer.result.sender_email or "",
            sender_domain=analyzer.result.sender_domain or "",
            sender_name=analyzer.result.sender_name,
            is_first_contact=analyzer.result.is_first_contact,
            verdict=analyzer.result.risk_level,
            matched_rules=matched_rules or None,
        )
        await self.history_repo.create(history)

    async def _update_domain_reputation(
        self, domain: str, analyzer: SenderAnalyzer
    ) -> None:
        if not domain:
            return

        rep = await self.domain_repo.get_by_domain(domain)
        now = datetime.now(timezone.utc)

        if not rep:
            category = "known_good"
            if analyzer.result.risk_level in ("high", "critical"):
                category = "suspicious"
            elif analyzer.result.is_blocked:
                category = "malicious"

            rep = DomainReputation(
                domain=domain,
                first_seen=now,
                last_seen=now,
                total_emails=1,
                suspicious_count=1 if analyzer.result.risk_level in ("medium", "high") else 0,
                malicious_count=1 if analyzer.result.risk_level == "critical" else 0,
                category=category,
            )
            self.db.add(rep)
        else:
            rep.last_seen = now
            rep.total_emails += 1
            if analyzer.result.risk_level in ("medium", "high"):
                rep.suspicious_count += 1
            if analyzer.result.risk_level == "critical":
                rep.malicious_count += 1

            total = rep.total_emails or 1
            malicious_ratio = (rep.malicious_count or 0) / total
            suspicious_ratio = (rep.suspicious_count or 0) / total

            if malicious_ratio > 0.3:
                rep.category = "malicious"
            elif suspicious_ratio > 0.3 or malicious_ratio > 0.1:
                rep.category = "suspicious"
            elif rep.total_emails > 5 and malicious_ratio < 0.05:
                rep.category = "known_good"
            else:
                rep.category = "unknown"

            rep.reputation_score = round(
                100 - (malicious_ratio * 80 + suspicious_ratio * 30), 1
            )

        await self.db.flush()

    async def check_reputation(self, email: str) -> SenderReputationResponse:
        domain = email.split("@")[1] if "@" in email else ""

        known = await self.known_repo.get_by_email(email)
        blocked_list = await self.blocked_repo.find_active(email, domain)
        blocked = blocked_list[0] if blocked_list else None
        domain_rep = await self.domain_repo.get_by_domain(domain)
        history_count = await self.history_repo.count_by_email(email)

        risk_score = 0.0
        risk_level = "unknown"
        matched_rules: list[str] = []

        if known:
            risk_score -= 5.0
            matched_rules.append("sender_in_contacts")

        if blocked:
            risk_score += 40.0
            risk_level = "critical"
            matched_rules.append("sender_in_blocklist")

        if history_count == 0:
            risk_score += 5.0
            matched_rules.append("sender_first_contact")

        if domain_rep:
            if domain_rep.category == "malicious":
                risk_score += 35.0
                matched_rules.append("sender_domain_malicious")
            elif domain_rep.category == "suspicious":
                risk_score += 15.0
                matched_rules.append("sender_domain_suspicious")

        risk_score = max(-20, min(100, risk_score))
        if risk_score <= 0:
            risk_level = "safe"
        elif risk_score < 10:
            risk_level = "low"
        elif risk_score < 25:
            risk_level = "medium"
        elif risk_score < 50:
            risk_level = "high"
        else:
            risk_level = "critical"

        return SenderReputationResponse(
            email=email,
            domain=domain,
            is_known_sender=known is not None,
            known_sender_verified=known.is_verified if known else False,
            is_blocked=blocked is not None,
            block_reason=blocked.reason if blocked else None,
            block_source=blocked.source if blocked else None,
            domain_reputation=domain_rep.category if domain_rep else "unknown",
            domain_reputation_score=domain_rep.reputation_score if domain_rep else None,
            first_contact=history_count == 0,
            risk_score=risk_score,
            risk_level=risk_level,
            matched_rules=matched_rules,
        )

    async def add_known_sender(
        self, email: str, display_name: str | None = None, notes: str | None = None
    ) -> KnownSender:
        domain = email.split("@")[1] if "@" in email else ""
        sender = KnownSender(
            email=email,
            display_name=display_name,
            domain=domain,
            source="manual",
            is_verified=True,
            confirmed_at=datetime.now(timezone.utc),
            notes=notes,
        )
        return await self.known_repo.create(sender)

    async def confirm_known_sender(self, sender_id: Any) -> KnownSender | None:
        sender = await self.known_repo.get_by_id(sender_id)
        if sender:
            sender.is_verified = True
            sender.confirmed_at = datetime.now(timezone.utc)
            await self.db.flush()
        return sender

    async def remove_known_sender(self, sender_id: Any) -> bool:
        sender = await self.known_repo.get_by_id(sender_id)
        if sender:
            await self.known_repo.delete(sender)
            return True
        return False

    async def list_known_senders(
        self, page: int = 1, page_size: int = 20, search: str | None = None
    ) -> tuple[list[KnownSender], int]:
        return await self.known_repo.list_paginated(page, page_size, search)

    async def add_blocked_sender(
        self,
        email: str | None = None,
        domain: str | None = None,
        pattern_type: str = "exact",
        reason: str | None = None,
        source: str = "manual",
        expires_at: datetime | None = None,
    ) -> BlockedSender:
        blocked = BlockedSender(
            email=email,
            domain=domain,
            pattern_type=pattern_type,
            reason=reason,
            source=source,
            is_active=True,
            expires_at=expires_at,
        )
        return await self.blocked_repo.create(blocked)

    async def remove_blocked_sender(self, sender_id: Any) -> bool:
        blocked = await self.blocked_repo.deactivate(sender_id)
        return blocked is not None

    async def list_blocked_senders(
        self, page: int = 1, page_size: int = 20, search: str | None = None, is_active: bool | None = None
    ) -> tuple[list[BlockedSender], int]:
        return await self.blocked_repo.list_paginated(page, page_size, search, is_active)

    def _extract_email(self, parsed_data: dict[str, Any]) -> str | None:
        headers = parsed_data.get("headers", {})
        from_header = headers.get("from", "")
        if isinstance(from_header, list):
            from_header = from_header[0]
        from_str = str(from_header) if from_header else ""
        match = re.search(r"<([^>]+)>", from_str)
        if match:
            return match.group(1).lower()
        if "@" in from_str:
            return from_str.strip().lower()
        return None
