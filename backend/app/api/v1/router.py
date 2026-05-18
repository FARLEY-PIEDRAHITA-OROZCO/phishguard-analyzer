from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import analysis, auth, findings, senders

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(analysis.router)
api_router.include_router(auth.router)
api_router.include_router(findings.router)
api_router.include_router(senders.router)
