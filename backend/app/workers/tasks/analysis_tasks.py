from __future__ import annotations

import uuid

from app.core.celery_app import celery_app
from app.core.logging import get_logger

logger = get_logger(__name__)


@celery_app.task(bind=True, max_retries=3, default_retry_delay=60)
def process_analysis_background(self, analysis_id: str) -> dict:
    logger.info(f"Background processing started for analysis {analysis_id}")
    try:
        from app.core.database import async_session_factory
        from app.services.analysis_service import AnalysisService

        import asyncio

        async def run() -> dict:
            async with async_session_factory() as session:
                service = AnalysisService(session)
                analysis = await service.run_analysis(uuid.UUID(analysis_id))
                return {
                    "status": analysis.status,
                    "risk_score": analysis.risk_score,
                    "risk_level": analysis.risk_level,
                }

        result = asyncio.run(run())
        logger.info(f"Background processing completed for analysis {analysis_id}")
        return result

    except Exception as exc:
        logger.error(
            f"Background processing failed for analysis {analysis_id}: {exc}",
            exc_info=True,
        )
        raise self.retry(exc=exc)


@celery_app.task(bind=True, max_retries=2)
def enrich_with_threat_intel(self, analysis_id: str, indicators: list[dict]) -> dict:
    logger.info(f"Threat intel enrichment started for analysis {analysis_id}")
    try:
        import asyncio
        from app.core.database import async_session_factory
        from app.models.analysis import ThreatIntelResult
        from app.services.threat_intel_service import ThreatIntelService

        threat_intel = ThreatIntelService()
        results = []

        async def run() -> list[dict]:
            enriched = []
            async with async_session_factory() as session:
                for indicator in indicators:
                    indicator_value = indicator.get("indicator", "")
                    indicator_type = indicator.get("indicator_type", "")
                    if not indicator_value or not indicator_type:
                        continue
                    provider_results = await threat_intel.check_indicator(
                        indicator_value, indicator_type
                    )
                    for pr in provider_results:
                        result = ThreatIntelResult(
                            analysis_id=uuid.UUID(analysis_id),
                            source=pr.get("source", "unknown"),
                            indicator_type=indicator_type,
                            indicator=indicator_value,
                            is_malicious=pr.get("is_malicious", False),
                            confidence=pr.get("confidence"),
                            severity=pr.get("severity"),
                            raw_response=pr.get("raw_response"),
                            normalized_data=pr.get("normalized_data"),
                            error=pr.get("error"),
                            response_time_ms=pr.get("response_time_ms"),
                        )
                        session.add(result)
                        enriched.append({
                            "source": result.source,
                            "indicator": result.indicator,
                            "indicator_type": result.indicator_type,
                            "is_malicious": result.is_malicious,
                            "confidence": result.confidence,
                        })
                    results.extend(enriched)
                await session.commit()
            return results

        enriched_data = asyncio.run(run())
        return {
            "analysis_id": analysis_id,
            "indicators_processed": len(indicators),
            "enriched_data": enriched_data,
        }
    except Exception as exc:
        logger.error(f"Threat intel enrichment failed: {exc}")
        raise self.retry(exc=exc)


@celery_app.task(bind=True)
def generate_report_background(self, analysis_id: str, format: str = "json") -> dict:
    logger.info(f"Report generation started for analysis {analysis_id} (format: {format})")
    try:
        import asyncio
        import json as json_mod
        from datetime import datetime, timezone
        from pathlib import Path

        from app.core.config import settings
        from app.core.database import async_session_factory
        from app.models.analysis import Analysis
        from app.services.report_service import ReportService
        from sqlalchemy import select
        from sqlalchemy.orm import selectinload

        async def run() -> dict:
            async with async_session_factory() as session:
                query = (
                    select(Analysis)
                    .where(Analysis.id == uuid.UUID(analysis_id))
                    .options(
                        selectinload(Analysis.findings),
                        selectinload(Analysis.urls),
                        selectinload(Analysis.dns_validations),
                        selectinload(Analysis.email_headers),
                    )
                )
                result = await session.execute(query)
                analysis = result.scalar_one_or_none()
                if not analysis:
                    raise ValueError(f"Analysis {analysis_id} not found")

                report_dir = Path(settings.REPORT_DIR)
                report_dir.mkdir(parents=True, exist_ok=True)

                if format == "json":
                    report_json = ReportService.generate_json_report(analysis)
                    filename = f"report_{analysis_id}_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.json"
                    filepath = report_dir / filename
                    filepath.write_text(report_json, encoding="utf-8")
                    return {
                        "analysis_id": analysis_id,
                        "format": format,
                        "status": "completed",
                        "report_url": f"/api/v1/analyses/{analysis_id}/report?format={format}",
                        "file_path": str(filepath),
                    }
                else:
                    return {
                        "analysis_id": analysis_id,
                        "format": format,
                        "status": "failed",
                        "error": f"Unsupported format: {format}",
                    }

        return asyncio.run(run())
    except Exception as exc:
        logger.error(f"Report generation failed: {exc}")
        raise self.retry(exc=exc)
