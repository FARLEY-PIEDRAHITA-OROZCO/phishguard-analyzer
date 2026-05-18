from __future__ import annotations

import time
from collections import defaultdict
from typing import Any

from app.core.config import settings
from app.core.exceptions import RateLimitError
from app.core.redis import get_redis
from redis.asyncio import Redis


class InMemoryRateLimiter:
    def __init__(self) -> None:
        self.minute_buckets: dict[str, list[float]] = defaultdict(list)
        self.hour_buckets: dict[str, list[float]] = defaultdict(list)

    def check(self, key: str) -> None:
        now = time.time()
        minute_ago = now - 60
        hour_ago = now - 3600

        minute_hits = [
            t for t in self.minute_buckets[key] if t > minute_ago
        ]
        hour_hits = [
            t for t in self.hour_buckets[key] if t > hour_ago
        ]

        if len(minute_hits) >= settings.RATE_LIMIT_PER_MINUTE:
            raise RateLimitError(
                detail="Rate limit exceeded. Try again later.",
                context={
                    "limit": settings.RATE_LIMIT_PER_MINUTE,
                    "window": "1 minute",
                    "retry_after": int(60 - (now - minute_hits[0])),
                },
            )

        if len(hour_hits) >= settings.RATE_LIMIT_PER_HOUR:
            raise RateLimitError(
                detail="Hourly rate limit exceeded. Try again later.",
                context={
                    "limit": settings.RATE_LIMIT_PER_HOUR,
                    "window": "1 hour",
                    "retry_after": int(3600 - (now - hour_hits[0])),
                },
            )

        self.minute_buckets[key].append(now)
        self.hour_buckets[key].append(now)

        if len(self.minute_buckets[key]) > settings.RATE_LIMIT_PER_MINUTE * 2:
            self.minute_buckets[key] = self.minute_buckets[key][-settings.RATE_LIMIT_PER_MINUTE:]

        if len(self.hour_buckets[key]) > settings.RATE_LIMIT_PER_HOUR * 2:
            self.hour_buckets[key] = self.hour_buckets[key][-settings.RATE_LIMIT_PER_HOUR:]

    async def check_async(self, key: str) -> None:
        self.check(key)

    def get_remaining(self, key: str) -> dict[str, int]:
        now = time.time()
        minute_ago = now - 60
        hour_ago = now - 3600

        minute_hits = len([t for t in self.minute_buckets[key] if t > minute_ago])
        hour_hits = len([t for t in self.hour_buckets[key] if t > hour_ago])

        return {
            "remaining_minute": max(0, settings.RATE_LIMIT_PER_MINUTE - minute_hits),
            "remaining_hour": max(0, settings.RATE_LIMIT_PER_HOUR - hour_hits),
            "reset_minute": int(60 - (now % 60)),
            "reset_hour": int(3600 - (now % 3600)),
        }


class RedisRateLimiter:
    MINUTE_WINDOW = 60
    HOUR_WINDOW = 3600

    async def check(self, key: str) -> None:
        now = time.time()
        redis: Redis = await get_redis()

        minute_key = f"ratelimit:{key}:minute"
        hour_key = f"ratelimit:{key}:hour"

        minute_cutoff = now - self.MINUTE_WINDOW
        hour_cutoff = now - self.HOUR_WINDOW

        pipe = redis.pipeline()
        pipe.zremrangebyscore(minute_key, 0, minute_cutoff)
        pipe.zcard(minute_key)
        pipe.zremrangebyscore(hour_key, 0, hour_cutoff)
        pipe.zcard(hour_key)
        results = await pipe.execute()

        minute_count = results[1]
        hour_count = results[3]

        if minute_count >= settings.RATE_LIMIT_PER_MINUTE:
            raise RateLimitError(
                detail="Rate limit exceeded. Try again later.",
                context={
                    "limit": settings.RATE_LIMIT_PER_MINUTE,
                    "window": "1 minute",
                    "retry_after": int(self.MINUTE_WINDOW - (now - minute_cutoff)),
                },
            )

        if hour_count >= settings.RATE_LIMIT_PER_HOUR:
            raise RateLimitError(
                detail="Hourly rate limit exceeded. Try again later.",
                context={
                    "limit": settings.RATE_LIMIT_PER_HOUR,
                    "window": "1 hour",
                    "retry_after": int(self.HOUR_WINDOW - (now - hour_cutoff)),
                },
            )

        pipe = redis.pipeline()
        pipe.zadd(minute_key, {str(now): now})
        pipe.expire(minute_key, self.MINUTE_WINDOW * 2)
        pipe.zadd(hour_key, {str(now): now})
        pipe.expire(hour_key, self.HOUR_WINDOW * 2)
        await pipe.execute()

    async def get_remaining(self, key: str) -> dict[str, int]:
        now = time.time()
        redis: Redis = await get_redis()

        minute_key = f"ratelimit:{key}:minute"
        hour_key = f"ratelimit:{key}:hour"

        pipe = redis.pipeline()
        pipe.zremrangebyscore(minute_key, 0, now - self.MINUTE_WINDOW)
        pipe.zcard(minute_key)
        pipe.zremrangebyscore(hour_key, 0, now - self.HOUR_WINDOW)
        pipe.zcard(hour_key)
        results = await pipe.execute()

        minute_hits = results[1]
        hour_hits = results[3]

        return {
            "remaining_minute": max(0, settings.RATE_LIMIT_PER_MINUTE - minute_hits),
            "remaining_hour": max(0, settings.RATE_LIMIT_PER_HOUR - hour_hits),
            "reset_minute": int(self.MINUTE_WINDOW - (now % self.MINUTE_WINDOW)),
            "reset_hour": int(self.HOUR_WINDOW - (now % self.HOUR_WINDOW)),
        }


rate_limiter = InMemoryRateLimiter()
redis_rate_limiter = RedisRateLimiter()
