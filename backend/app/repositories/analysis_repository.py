from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import selectinload

from app.models.analysis import (
    Analysis,
    AnalyzedURL,
    DNSValidation,
    EmailHeader,
    Finding,
    FindingFeedback,
    ThreatIntelResult,
)
from app.repositories.base import BaseRepository


class AnalysisRepository(BaseRepository[Analysis]):
    def __init__(self, db: Any) -> None:
        super().__init__(db, Analysis)

    async def get_with_relations(
        self,
        analysis_id: Any,
        include_deleted: bool = False,
    ) -> Analysis | None:
        query = (
            select(Analysis)
            .where(Analysis.id == analysis_id)
            .options(
                selectinload(Analysis.findings).selectinload(Finding.feedback),
                selectinload(Analysis.urls),
                selectinload(Analysis.dns_validations),
                selectinload(Analysis.threat_intel),
                selectinload(Analysis.email_headers),
            )
        )
        if not include_deleted:
            query = query.where(Analysis.is_deleted == False)
        result = await self.db.execute(query)
        return result.scalar_one_or_none()

    async def get_with_relations_light(
        self,
        analysis_id: Any,
        include_deleted: bool = False,
    ) -> Analysis | None:
        query = (
            select(Analysis)
            .where(Analysis.id == analysis_id)
            .options(
                selectinload(Analysis.findings),
                selectinload(Analysis.urls),
                selectinload(Analysis.dns_validations),
                selectinload(Analysis.email_headers),
            )
        )
        if not include_deleted:
            query = query.where(Analysis.is_deleted == False)
        result = await self.db.execute(query)
        return result.scalar_one_or_none()

    async def list_paginated(
        self,
        page: int = 1,
        page_size: int = 20,
        status: str | None = None,
        risk_level: str | None = None,
        search: str | None = None,
    ) -> tuple[list[Analysis], int]:
        query = select(Analysis).where(Analysis.is_deleted == False)

        if status:
            query = query.where(Analysis.status == status)
        if risk_level:
            query = query.where(Analysis.risk_level == risk_level)
        if search:
            query = query.where(Analysis.original_filename.ilike(f"%{search}%"))

        count_query = select(func.count()).select_from(query.subquery())
        total_result = await self.db.execute(count_query)
        total = total_result.scalar() or 0

        query = query.order_by(Analysis.created_at.desc())
        query = query.offset((page - 1) * page_size).limit(page_size)

        result = await self.db.execute(query)
        return list(result.scalars().all()), total

    async def soft_delete(self, analysis_id: Any) -> Analysis | None:
        analysis = await self.get_by_id(analysis_id)
        if analysis:
            analysis.is_deleted = True
            analysis.deleted_at = datetime.now(timezone.utc)
            await self.db.flush()
        return analysis


class FindingRepository(BaseRepository[Finding]):
    def __init__(self, db: Any) -> None:
        super().__init__(db, Finding)

    async def get_by_id_with_feedback(self, finding_id: Any) -> Finding | None:
        result = await self.db.execute(
            select(Finding)
            .where(Finding.id == finding_id)
            .options(selectinload(Finding.feedback))
        )
        return result.scalar_one_or_none()

    async def get_provider_stats(self) -> list[dict[str, Any]]:
        from sqlalchemy import Integer, cast

        query = select(
            Finding.source,
            func.count(FindingFeedback.id).label("total"),
            func.sum(cast(FindingFeedback.is_positive, Integer)).label("positive"),
        ).join(
            FindingFeedback, FindingFeedback.finding_id == Finding.id
        ).where(
            Finding.source.isnot(None),
            Finding.source != "",
        ).group_by(Finding.source)

        result = await self.db.execute(query)
        rows = result.all()
        providers = [
            {
                "source": row.source,
                "total": row.total,
                "positive": row.positive or 0,
                "accuracy_pct": round((row.positive or 0) / row.total * 100, 1)
                if row.total > 0 else 0.0,
            }
            for row in rows
        ]
        providers.sort(key=lambda p: p["total"], reverse=True)
        return providers


class FindingFeedbackRepository(BaseRepository[FindingFeedback]):
    def __init__(self, db: Any) -> None:
        super().__init__(db, FindingFeedback)

    async def upsert(self, finding_id: Any, is_positive: bool) -> FindingFeedback:
        result = await self.db.execute(
            select(FindingFeedback).where(FindingFeedback.finding_id == finding_id)
        )
        fb = result.scalar_one_or_none()
        if fb:
            fb.is_positive = is_positive
        else:
            fb = FindingFeedback(finding_id=finding_id, is_positive=is_positive)
            self.db.add(fb)
        await self.db.flush()
        await self.db.refresh(fb)
        return fb
