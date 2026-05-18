from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy import Integer, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.api.deps import get_analysis_db
from app.models.analysis import Finding, FindingFeedback
from app.repositories.analysis_repository import FindingFeedbackRepository, FindingRepository
from app.schemas.analysis import FindingFeedbackCreate, FindingFeedbackResponse
from app.schemas.api import StandardResponse
from pydantic import BaseModel

router = APIRouter(prefix="/findings", tags=["findings"])


class ProviderReliabilityEntry(BaseModel):
    source: str
    total: int
    positive: int
    accuracy_pct: float


class ProviderReliabilityResponse(BaseModel):
    providers: list[ProviderReliabilityEntry]


@router.get(
    "/feedback/provider-stats",
    response_model=StandardResponse[ProviderReliabilityResponse],
)
async def get_provider_reliability_stats(
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[ProviderReliabilityResponse]:
    repo = FindingRepository(db)
    stats = await repo.get_provider_stats()

    providers = [
        ProviderReliabilityEntry(
            source=s["source"],
            total=s["total"],
            positive=s["positive"],
            accuracy_pct=s["accuracy_pct"],
        )
        for s in stats
    ]

    return StandardResponse(
        success=True,
        data=ProviderReliabilityResponse(providers=providers),
    )


@router.post(
    "/{finding_id}/feedback",
    response_model=StandardResponse[FindingFeedbackResponse],
)
async def submit_finding_feedback(
    finding_id: uuid.UUID,
    body: FindingFeedbackCreate,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[FindingFeedbackResponse]:
    finding_repo = FindingRepository(db)
    feedback_repo = FindingFeedbackRepository(db)

    finding = await finding_repo.get_by_id_with_feedback(finding_id)

    if not finding:
        return StandardResponse(
            success=False,
            error="Finding not found",
            error_code="NOT_FOUND",
        )

    fb = await feedback_repo.upsert(finding_id, body.is_positive)

    return StandardResponse(
        success=True,
        data=FindingFeedbackResponse(
            id=fb.id,
            is_positive=fb.is_positive,
            created_at=fb.created_at,
        ),
    )
