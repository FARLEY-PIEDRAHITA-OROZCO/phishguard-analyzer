from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_analysis_db
from app.schemas.api import PaginatedResponse, StandardResponse
from app.schemas.sender import (
    BlockedSenderCreate,
    BlockedSenderResponse,
    KnownSenderCreate,
    KnownSenderResponse,
    SenderHistoryResponse,
    SenderReputationResponse,
)
from app.services.sender_service import SenderService

router = APIRouter(prefix="/senders", tags=["senders"])


@router.get("/reputation/{email:path}", response_model=StandardResponse[SenderReputationResponse])
async def check_sender_reputation(
    email: str,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[SenderReputationResponse]:
    service = SenderService(db)
    reputation = await service.check_reputation(email)
    return StandardResponse(success=True, data=reputation)


@router.post("/known", response_model=StandardResponse[KnownSenderResponse], status_code=201)
async def add_known_sender(
    body: KnownSenderCreate,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[KnownSenderResponse]:
    service = SenderService(db)
    sender = await service.add_known_sender(
        email=body.email,
        display_name=body.display_name,
        notes=body.notes,
    )
    await db.commit()
    return StandardResponse(
        success=True,
        data=KnownSenderResponse(
            id=sender.id,
            email=sender.email,
            display_name=sender.display_name,
            domain=sender.domain,
            source=sender.source,
            is_verified=sender.is_verified,
            notes=sender.notes,
            confirmed_at=sender.confirmed_at,
            created_at=sender.created_at,
        ),
    )


@router.get("/known", response_model=PaginatedResponse[KnownSenderResponse])
async def list_known_senders(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(None),
    db: AsyncSession = Depends(get_analysis_db),
) -> PaginatedResponse[KnownSenderResponse]:
    service = SenderService(db)
    senders, total = await service.list_known_senders(
        page=page, page_size=page_size, search=search
    )
    total_pages = max(1, (total + page_size - 1) // page_size)

    return PaginatedResponse(
        success=True,
        data=[
            KnownSenderResponse(
                id=s.id,
                email=s.email,
                display_name=s.display_name,
                domain=s.domain,
                source=s.source,
                is_verified=s.is_verified,
                notes=s.notes,
                confirmed_at=s.confirmed_at,
                created_at=s.created_at,
            )
            for s in senders
        ],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.delete("/known/{sender_id}", response_model=StandardResponse)
async def remove_known_sender(
    sender_id: uuid.UUID,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse:
    service = SenderService(db)
    deleted = await service.remove_known_sender(sender_id)
    if not deleted:
        return StandardResponse(
            success=False,
            error="Known sender not found",
            error_code="NOT_FOUND",
        )
    await db.commit()
    return StandardResponse(success=True, message="Known sender removed")


@router.post("/known/{sender_id}/confirm", response_model=StandardResponse[KnownSenderResponse])
async def confirm_known_sender(
    sender_id: uuid.UUID,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[KnownSenderResponse]:
    service = SenderService(db)
    sender = await service.confirm_known_sender(sender_id)
    if not sender:
        return StandardResponse(
            success=False,
            error="Known sender not found",
            error_code="NOT_FOUND",
        )
    await db.commit()
    return StandardResponse(
        success=True,
        data=KnownSenderResponse(
            id=sender.id,
            email=sender.email,
            display_name=sender.display_name,
            domain=sender.domain,
            source=sender.source,
            is_verified=sender.is_verified,
            notes=sender.notes,
            confirmed_at=sender.confirmed_at,
            created_at=sender.created_at,
        ),
    )


@router.post("/blocked", response_model=StandardResponse[BlockedSenderResponse], status_code=201)
async def add_blocked_sender(
    body: BlockedSenderCreate,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[BlockedSenderResponse]:
    service = SenderService(db)
    blocked = await service.add_blocked_sender(
        email=body.email,
        domain=body.domain,
        pattern_type=body.pattern_type,
        reason=body.reason,
        source=body.source,
        expires_at=body.expires_at,
    )
    await db.commit()
    return StandardResponse(
        success=True,
        data=BlockedSenderResponse(
            id=blocked.id,
            email=blocked.email,
            domain=blocked.domain,
            pattern_type=blocked.pattern_type,
            reason=blocked.reason,
            reported_by=blocked.reported_by,
            source=blocked.source,
            is_active=blocked.is_active,
            expires_at=blocked.expires_at,
            created_at=blocked.created_at,
        ),
    )


@router.get("/blocked", response_model=PaginatedResponse[BlockedSenderResponse])
async def list_blocked_senders(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    search: str | None = Query(None),
    is_active: bool | None = Query(None),
    db: AsyncSession = Depends(get_analysis_db),
) -> PaginatedResponse[BlockedSenderResponse]:
    service = SenderService(db)
    senders, total = await service.list_blocked_senders(
        page=page, page_size=page_size, search=search, is_active=is_active
    )
    total_pages = max(1, (total + page_size - 1) // page_size)

    return PaginatedResponse(
        success=True,
        data=[
            BlockedSenderResponse(
                id=s.id,
                email=s.email,
                domain=s.domain,
                pattern_type=s.pattern_type,
                reason=s.reason,
                reported_by=s.reported_by,
                source=s.source,
                is_active=s.is_active,
                expires_at=s.expires_at,
                created_at=s.created_at,
            )
            for s in senders
        ],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.delete("/blocked/{sender_id}", response_model=StandardResponse)
async def remove_blocked_sender(
    sender_id: uuid.UUID,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse:
    service = SenderService(db)
    removed = await service.remove_blocked_sender(sender_id)
    if not removed:
        return StandardResponse(
            success=False,
            error="Blocked sender not found",
            error_code="NOT_FOUND",
        )
    await db.commit()
    return StandardResponse(success=True, message="Blocked sender deactivated")


@router.post("/blocked/{sender_id}/deactivate", response_model=StandardResponse)
async def deactivate_blocked_sender(
    sender_id: uuid.UUID,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse:
    service = SenderService(db)
    removed = await service.remove_blocked_sender(sender_id)
    if not removed:
        return StandardResponse(
            success=False,
            error="Blocked sender not found",
            error_code="NOT_FOUND",
        )
    await db.commit()
    return StandardResponse(success=True, message="Blocked sender deactivated")
