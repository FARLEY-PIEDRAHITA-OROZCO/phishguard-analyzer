from __future__ import annotations

import time
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware

from app.api.v1.router import api_router
from app.core.config import settings
from app.core.database import close_db, init_db
from app.core.logging import get_logger, setup_logging
from app.core.redis import close_redis, init_redis
from app.middleware.security import ExceptionHandlerMiddleware, SecurityHeadersMiddleware

setup_logging()
logger = get_logger(__name__)

startup_time = time.monotonic()


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "Starting PhishGuard Analyzer",
        extra={
            "version": settings.VERSION,
            "environment": settings.ENVIRONMENT,
        },
    )
    await init_db()
    await init_redis()
    logger.info("Database and Redis initialized")
    yield
    await close_db()
    await close_redis()
    logger.info("Database and Redis connections closed")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.VERSION,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
    openapi_url="/openapi.json" if settings.DEBUG else None,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=[
        "Content-Type",
        "Authorization",
        "X-API-Key",
        "X-Request-ID",
    ],
)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(ExceptionHandlerMiddleware)
app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["*"],
)

app.include_router(api_router)


@app.get("/health", tags=["system"])
async def health_check():
    uptime = time.monotonic() - startup_time
    return {
        "status": "healthy",
        "version": settings.VERSION,
        "uptime_seconds": round(uptime, 2),
        "environment": settings.ENVIRONMENT,
    }


@app.get("/", tags=["system"])
async def root():
    return {
        "name": settings.APP_NAME,
        "version": settings.VERSION,
        "docs": "/docs",
    }
