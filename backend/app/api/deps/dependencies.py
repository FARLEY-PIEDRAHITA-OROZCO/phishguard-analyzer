from __future__ import annotations

from typing import AsyncGenerator

from fastapi import Depends, Request
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.redis import get_redis
from app.security.rate_limiter import rate_limiter, redis_rate_limiter


async def get_analysis_db() -> AsyncGenerator[AsyncSession, None]:
    async for session in get_db():
        yield session


async def check_rate_limit(request: Request) -> None:
    client_ip = request.client.host if request.client else "unknown"
    try:
        redis = await get_redis()
        await redis.ping()
        await redis_rate_limiter.check(client_ip)
    except Exception:
        await rate_limiter.check_async(client_ip)
