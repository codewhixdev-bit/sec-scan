import time
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import HTTPException

from app.core.store import KeyValueStore

BURST_LIMIT = 2
BURST_WINDOW_SECONDS = 60
DAILY_LIMIT = 5
DAILY_WINDOW_SECONDS = 86400


@dataclass(frozen=True)
class RateLimitStatus:
    limit: int
    remaining: int
    reset_epoch: int

    @property
    def reset_at_iso(self) -> str:
        return datetime.fromtimestamp(self.reset_epoch, tz=timezone.utc).isoformat()

    def to_headers(self) -> dict[str, str]:
        return {
            "X-RateLimit-Limit": str(self.limit),
            "X-RateLimit-Remaining": str(self.remaining),
            "X-RateLimit-Reset": str(self.reset_epoch),
        }


class DualWindowRateLimiter:
    """
    Dual-window rate limiter backed by Upstash Redis or in-memory TTL store:
    - Burst: max 2 requests per 60s (rate:burst:{ip})
    - Daily: max 8 uncached scans per rolling 24h (rate:day:{ip})
    """

    def __init__(
        self,
        store: KeyValueStore,
        burst_limit: int = BURST_LIMIT,
        burst_window_seconds: int = BURST_WINDOW_SECONDS,
        daily_limit: int = DAILY_LIMIT,
        daily_window_seconds: int = DAILY_WINDOW_SECONDS,
    ) -> None:
        self.store = store
        self.burst_limit = burst_limit
        self.burst_window_seconds = burst_window_seconds
        self.daily_limit = daily_limit
        self.daily_window_seconds = daily_window_seconds

    async def get_daily_status(self, client_ip: str) -> RateLimitStatus:
        count, ttl = await self.store.get_count_and_ttl(f"rate:day:{client_ip}")
        now = int(time.time())
        remaining = max(0, self.daily_limit - count)
        reset_epoch = now + (ttl if ttl > 0 else self.daily_window_seconds)
        return RateLimitStatus(
            limit=self.daily_limit,
            remaining=remaining,
            reset_epoch=reset_epoch,
        )

    async def enforce_burst(self, client_ip: str) -> None:
        key = f"rate:burst:{client_ip}"
        count, ttl = await self.store.incr_with_ttl(key, self.burst_window_seconds)
        if count > self.burst_limit:
            daily = await self.get_daily_status(client_ip)
            headers = {
                **daily.to_headers(),
                "Retry-After": str(max(1, ttl)),
            }
            raise HTTPException(
                status_code=429,
                detail=f"Burst rate limit exceeded. Try again in {max(1, ttl)}s.",
                headers=headers,
            )

    async def consume_daily_quota(self, client_ip: str) -> RateLimitStatus:
        key = f"rate:day:{client_ip}"
        count, ttl = await self.store.incr_with_ttl(key, self.daily_window_seconds)
        now = int(time.time())
        reset_epoch = now + max(1, ttl)

        if count > self.daily_limit:
            status = RateLimitStatus(
                limit=self.daily_limit,
                remaining=0,
                reset_epoch=reset_epoch,
            )
            raise HTTPException(
                status_code=429,
                detail=f"Daily scan quota ({self.daily_limit}/24h) exceeded. Try again in {max(1, ttl)}s.",
                headers={
                    **status.to_headers(),
                    "Retry-After": str(max(1, ttl)),
                },
            )

        return RateLimitStatus(
            limit=self.daily_limit,
            remaining=max(0, self.daily_limit - count),
            reset_epoch=reset_epoch,
        )
