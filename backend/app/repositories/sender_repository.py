from __future__ import annotations

from typing import Any

from sqlalchemy import func, or_, select

from app.models.sender import (
    BlockedSender,
    DomainReputation,
    KnownSender,
    SenderHistory,
)
from app.repositories.base import BaseRepository


class KnownSenderRepository(BaseRepository[KnownSender]):
    def __init__(self, db: Any) -> None:
        super().__init__(db, KnownSender)

    async def get_by_email(self, email: str) -> KnownSender | None:
        result = await self.db.execute(
            select(KnownSender).where(KnownSender.email == email)
        )
        return result.scalar_one_or_none()

    async def get_by_email_or_domain(
        self, email: str, domain: str
    ) -> list[KnownSender]:
        result = await self.db.execute(
            select(KnownSender).where(
                or_(KnownSender.email == email, KnownSender.domain == domain)
            )
        )
        return list(result.scalars().all())

    async def list_paginated(
        self,
        page: int = 1,
        page_size: int = 20,
        search: str | None = None,
    ) -> tuple[list[KnownSender], int]:
        query = select(KnownSender)
        if search:
            query = query.where(
                or_(
                    KnownSender.email.ilike(f"%{search}%"),
                    KnownSender.display_name.ilike(f"%{search}%"),
                )
            )
        count_query = select(func.count()).select_from(query.subquery())
        total_result = await self.db.execute(count_query)
        total = total_result.scalar() or 0

        query = query.order_by(KnownSender.created_at.desc())
        query = query.offset((page - 1) * page_size).limit(page_size)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total


class BlockedSenderRepository(BaseRepository[BlockedSender]):
    def __init__(self, db: Any) -> None:
        super().__init__(db, BlockedSender)

    async def find_active_by_email_or_domain(
        self, email: str, domain: str
    ) -> list[BlockedSender]:
        result = await self.db.execute(
            select(BlockedSender).where(
                BlockedSender.is_active == True,
                or_(
                    BlockedSender.email == email,
                    BlockedSender.domain == domain,
                    BlockedSender.email == f"*@{domain}",
                    BlockedSender.pattern_type == "wildcard",
                ),
            )
        )
        return list(result.scalars().all())

    async def find_active(
        self, email: str, domain: str
    ) -> list[BlockedSender]:
        result = await self.db.execute(
            select(BlockedSender).where(
                BlockedSender.is_active == True,
                or_(
                    BlockedSender.email == email,
                    BlockedSender.domain == domain,
                ),
            )
        )
        return list(result.scalars().all())

    async def list_paginated(
        self,
        page: int = 1,
        page_size: int = 20,
        search: str | None = None,
        is_active: bool | None = None,
    ) -> tuple[list[BlockedSender], int]:
        query = select(BlockedSender)
        if is_active is not None:
            query = query.where(BlockedSender.is_active == is_active)
        if search:
            query = query.where(
                or_(
                    BlockedSender.email.ilike(f"%{search}%"),
                    BlockedSender.domain.ilike(f"%{search}%"),
                )
            )
        count_query = select(func.count()).select_from(query.subquery())
        total_result = await self.db.execute(count_query)
        total = total_result.scalar() or 0

        query = query.order_by(BlockedSender.created_at.desc())
        query = query.offset((page - 1) * page_size).limit(page_size)
        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def deactivate(self, sender_id: Any) -> BlockedSender | None:
        blocked = await self.get_by_id(sender_id)
        if blocked:
            blocked.is_active = False
            await self.db.flush()
        return blocked


class DomainReputationRepository(BaseRepository[DomainReputation]):
    def __init__(self, db: Any) -> None:
        super().__init__(db, DomainReputation)

    async def get_by_domain(self, domain: str) -> DomainReputation | None:
        result = await self.db.execute(
            select(DomainReputation).where(DomainReputation.domain == domain)
        )
        return result.scalar_one_or_none()

    async def upsert(
        self,
        domain: str,
        category: str,
        reputation_score: float,
        is_malicious: bool = False,
    ) -> DomainReputation:
        existing = await self.get_by_domain(domain)
        if existing:
            existing.total_emails += 1
            if is_malicious:
                existing.malicious_count += 1
            existing.category = category
            existing.reputation_score = reputation_score
            await self.db.flush()
            await self.db.refresh(existing)
            return existing
        rep = DomainReputation(
            domain=domain,
            category=category,
            reputation_score=reputation_score,
            total_emails=1,
            malicious_count=1 if is_malicious else 0,
        )
        self.db.add(rep)
        await self.db.flush()
        await self.db.refresh(rep)
        return rep


class SenderHistoryRepository(BaseRepository[SenderHistory]):
    def __init__(self, db: Any) -> None:
        super().__init__(db, SenderHistory)

    async def count_by_email(self, email: str) -> int:
        result = await self.db.execute(
            select(func.count(SenderHistory.id)).where(
                SenderHistory.sender_email == email
            )
        )
        return result.scalar() or 0

    async def create(self, instance: SenderHistory) -> SenderHistory:
        self.db.add(instance)
        await self.db.flush()
        return instance
