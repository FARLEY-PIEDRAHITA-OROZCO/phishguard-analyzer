from __future__ import annotations

import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, File, Form, Request, Response, UploadFile
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import check_rate_limit, get_analysis_db
from app.core.exceptions import FileValidationError
from app.core.logging import get_logger
from app.models.analysis import Analysis
from app.schemas.analysis import (
    AnalysisCreateResponse,
    AnalysisListResponse,
    AnalysisResponse,
)
from app.schemas.api import PaginatedResponse, StandardResponse
from app.repositories.analysis_repository import AnalysisRepository
from app.security.validation import InputValidator
from app.services.analysis_service import AnalysisService
from app.services.report_service import ReportService
from pydantic import BaseModel
from app.analyzers.dns.validator import DNSValidator


class DNSValidateRequest(BaseModel):
    domain: str
    dkim_selector: str = "default"


class DNSValidateResponse(BaseModel):
    domain: str
    results: dict[str, dict]
    findings: list[dict]
    risk_score: float

logger = get_logger(__name__)

router = APIRouter(prefix="/analyses", tags=["analyses"])


@router.post(
    "/upload",
    response_model=StandardResponse[AnalysisCreateResponse],
    status_code=201,
)
async def upload_email(
    request: Request,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_analysis_db),
    _: None = Depends(check_rate_limit),
) -> StandardResponse[AnalysisCreateResponse]:
    content = await file.read()
    InputValidator.validate_file_upload(
        file.filename or "upload.eml", content
    )

    ext = Path(file.filename or "upload.eml").suffix.lower()
    source_type = "txt" if ext == ".txt" else "eml"

    service = AnalysisService(db)
    analysis = await service.create_analysis(
        source_type=source_type,
        content=content,
        filename=file.filename,
    )

    analysis = await service.run_analysis(analysis.id)

    return StandardResponse(
        success=True,
        data=AnalysisCreateResponse(
            id=analysis.id,
            status=analysis.status,
            message="Email analysis completed",
        ),
    )


@router.post(
    "/headers",
    response_model=StandardResponse[AnalysisCreateResponse],
    status_code=201,
)
async def analyze_headers(
    request: Request,
    raw_headers: str = Form(...),
    db: AsyncSession = Depends(get_analysis_db),
    _: None = Depends(check_rate_limit),
) -> StandardResponse[AnalysisCreateResponse]:
    sanitized_headers = InputValidator.validate_raw_headers(raw_headers)

    service = AnalysisService(db)
    analysis = await service.create_analysis(
        source_type="raw_headers",
        content=sanitized_headers,
    )

    analysis = await service.run_analysis(analysis.id)

    return StandardResponse(
        success=True,
        data=AnalysisCreateResponse(
            id=analysis.id,
            status=analysis.status,
            message="Header analysis completed",
        ),
    )


@router.post(
    "/text",
    response_model=StandardResponse[AnalysisCreateResponse],
    status_code=201,
)
async def analyze_text(
    request: Request,
    text: str = Form(...),
    db: AsyncSession = Depends(get_analysis_db),
    _: None = Depends(check_rate_limit),
) -> StandardResponse[AnalysisCreateResponse]:
    if not text.strip():
        raise FileValidationError(detail="Text content cannot be empty")

    if len(text) > 50000:
        raise FileValidationError(detail="Text too long (max 50000 characters)")

    service = AnalysisService(db)
    analysis = await service.create_analysis(
        source_type="text",
        content=text,
    )

    analysis = await service.run_analysis(analysis.id)

    return StandardResponse(
        success=True,
        data=AnalysisCreateResponse(
            id=analysis.id,
            status=analysis.status,
            message="Text analysis completed",
        ),
    )


@router.get(
    "/{analysis_id}",
    response_model=StandardResponse[AnalysisResponse],
)
async def get_analysis(
    analysis_id: uuid.UUID,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse[AnalysisResponse]:
    repo = AnalysisRepository(db)
    analysis = await repo.get_with_relations(analysis_id)

    if not analysis:
        return StandardResponse(
            success=False,
            error="Analysis not found",
            error_code="NOT_FOUND",
        )

    response = AnalysisResponse(
        id=analysis.id,
        status=analysis.status,
        source_type=analysis.source_type,
        original_filename=analysis.original_filename,
        risk_score=analysis.risk_score,
        risk_level=analysis.risk_level,
        confidence_score=analysis.confidence_score,
        summary=analysis.summary,
        error_message=analysis.error_message,
        created_at=analysis.created_at,
        completed_at=analysis.completed_at,
        analysis_duration_ms=analysis.analysis_duration_ms,
        findings=[
            {
                "id": f.id,
                "category": f.category,
                "finding_type": f.finding_type,
                "severity": f.severity,
                "title": f.title,
                "description": f.description,
                "detail": f.detail,
                "recommendation": f.recommendation,
                "score_impact": f.score_impact,
                "is_ioc": f.is_ioc,
                "created_at": f.created_at,
                "feedback": {
                    "id": f.feedback.id,
                    "is_positive": f.feedback.is_positive,
                    "created_at": f.feedback.created_at,
                } if f.feedback else None,
            }
            for f in analysis.findings
        ],
        urls=[
            {
                "id": u.id,
                "original_url": u.original_url,
                "normalized_url": u.normalized_url,
                "domain": u.domain,
                "tld": u.tld,
                "registered_domain": u.registered_domain,
                "is_suspicious": u.is_suspicious,
                "risk_score": u.risk_score,
                "risk_factors": u.risk_factors,
                "redirect_chain": u.redirect_chain,
                "resolved_ip": u.resolved_ip,
                "is_shortened": u.is_shortened,
                "has_punycode": u.has_punycode,
                "has_homoglyph": u.has_homoglyph,
                "is_typosquatted": u.is_typosquatted,
                "threat_type": u.threat_type,
                "isioc": u.isioc,
            }
            for u in analysis.urls
        ],
        dns_validations=[
            {
                "id": d.id,
                "record_type": d.record_type,
                "domain": d.domain,
                "selector": d.selector,
                "status": d.status,
                "raw_records": d.raw_records,
                "parsed_result": d.parsed_result,
                "is_valid": d.is_valid,
                "warnings": d.warnings,
                "errors": d.errors,
                "response_time_ms": d.response_time_ms,
                "detail": d.detail,
            }
            for d in analysis.dns_validations
        ],
        threat_intel=[
            {
                "id": t.id,
                "source": t.source,
                "indicator_type": t.indicator_type,
                "indicator": t.indicator,
                "is_malicious": t.is_malicious,
                "confidence": t.confidence,
                "severity": t.severity,
                "raw_response": t.raw_response,
                "normalized_data": t.normalized_data,
                "error": t.error,
                "response_time_ms": t.response_time_ms,
            }
            for t in analysis.threat_intel
        ],
        email_headers=[
            {
                "id": h.id,
                "header_name": h.header_name,
                "header_value": h.header_value,
                "decoded_value": h.decoded_value,
                "is_suspicious": h.is_suspicious,
                "anomalies": h.anomalies,
                "analysis_result": h.analysis_result,
            }
            for h in analysis.email_headers
        ],
    )

    return StandardResponse(success=True, data=response)


@router.get(
    "/",
    response_model=PaginatedResponse[AnalysisListResponse],
)
async def list_analyses(
    page: int = 1,
    page_size: int = 20,
    status: str | None = None,
    risk_level: str | None = None,
    search: str | None = None,
    db: AsyncSession = Depends(get_analysis_db),
) -> PaginatedResponse[AnalysisListResponse]:
    repo = AnalysisRepository(db)
    analyses, total = await repo.list_paginated(page, page_size, status, risk_level, search)

    total_pages = max(1, (total + page_size - 1) // page_size)

    return PaginatedResponse(
        success=True,
        data=[
            AnalysisListResponse(
                id=a.id,
                status=a.status,
                source_type=a.source_type,
                original_filename=a.original_filename,
                risk_score=a.risk_score,
                risk_level=a.risk_level,
                created_at=a.created_at,
                summary=a.summary,
            )
            for a in analyses
        ],
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.delete(
    "/{analysis_id}",
    response_model=StandardResponse,
)
async def delete_analysis(
    analysis_id: uuid.UUID,
    db: AsyncSession = Depends(get_analysis_db),
) -> StandardResponse:
    repo = AnalysisRepository(db)
    analysis = await repo.soft_delete(analysis_id)

    if not analysis:
        return StandardResponse(
            success=False,
            error="Analysis not found",
            error_code="NOT_FOUND",
        )

    await db.commit()

    return StandardResponse(
        success=True,
        message="Analysis deleted successfully",
    )


@router.post(
    "/dns/validate",
    response_model=StandardResponse[DNSValidateResponse],
)
async def validate_dns(
    body: DNSValidateRequest,
) -> StandardResponse[DNSValidateResponse]:
    validator = DNSValidator(domain=body.domain, dkim_selector=body.dkim_selector)
    result = await validator.validate_all()
    return StandardResponse(
        success=True,
        data=DNSValidateResponse(
            domain=result.domain,
            results=result.results,
            findings=[f.to_dict() for f in result.findings],
            risk_score=result.risk_score,
        ),
    )


@router.get(
    "/{analysis_id}/report/pdf",
    response_class=Response,
)
async def download_analysis_report_pdf(
    analysis_id: uuid.UUID,
    db: AsyncSession = Depends(get_analysis_db),
) -> Response:
    repo = AnalysisRepository(db)
    analysis = await repo.get_with_relations_light(analysis_id)

    if not analysis:
        return Response(
            status_code=404,
            content='{"success":false,"error":"Analysis not found","error_code":"NOT_FOUND"}',
            media_type="application/json",
        )

    pdf_bytes = ReportService.generate_pdf_report(analysis)
    filename = f"phishguard-report-{analysis_id}.pdf"

    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )


@router.get(
    "/{analysis_id}/report",
    response_class=Response,
)
async def download_analysis_report(
    analysis_id: uuid.UUID,
    db: AsyncSession = Depends(get_analysis_db),
) -> Response:
    repo = AnalysisRepository(db)
    analysis = await repo.get_with_relations(analysis_id)

    if not analysis:
        return Response(
            status_code=404,
            content='{"success":false,"error":"Analysis not found","error_code":"NOT_FOUND"}',
            media_type="application/json",
        )

    report_json = ReportService.generate_json_report(analysis)
    filename = f"phishguard-report-{analysis_id}.json"

    return Response(
        content=report_json,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
        },
    )
