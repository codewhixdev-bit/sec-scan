import time
from collections import OrderedDict
from threading import Lock
from typing import Protocol

from upstash_redis.asyncio import Redis


class KeyValueStore(Protocol):
    async def get(self, key: str) -> str | None: ...
    async def set(
        self, key: str, value: str, *, ex: int | None = None, nx: bool = False
    ) -> bool: ...
    async def incr_with_ttl(self, key: str, window_seconds: int) -> tuple[int, int]: ...
    async def get_count_and_ttl(self, key: str) -> tuple[int, int]: ...
    async def delete(self, key: str) -> None: ...


class InMemoryTTLStore:
    """In-memory TTL store fallback for local development and tests."""

    def __init__(self, max_entries: int = 1000) -> None:
        self.max_entries = max_entries
        self._data: OrderedDict[str, tuple[str, float | None]] = OrderedDict()
        self._lock = Lock()

    def _purge_if_expired(self, key: str, now: float) -> None:
        entry = self._data.get(key)
        if entry is not None and entry[1] is not None and now >= entry[1]:
            del self._data[key]

    async def get(self, key: str) -> str | None:
        now = time.monotonic()
        with self._lock:
            self._purge_if_expired(key, now)
            entry = self._data.get(key)
            if entry is None:
                return None
            self._data.move_to_end(key)
            return entry[0]

    async def set(
        self, key: str, value: str, *, ex: int | None = None, nx: bool = False
    ) -> bool:
        now = time.monotonic()
        expires_at = now + ex if ex is not None else None
        with self._lock:
            self._purge_if_expired(key, now)
            if nx and key in self._data:
                return False
            self._data[key] = (value, expires_at)
            self._data.move_to_end(key)
            while len(self._data) > self.max_entries:
                self._data.popitem(last=False)
            return True

    async def incr_with_ttl(self, key: str, window_seconds: int) -> tuple[int, int]:
        now = time.monotonic()
        with self._lock:
            self._purge_if_expired(key, now)
            entry = self._data.get(key)
            if entry is None:
                expires_at = now + window_seconds
                self._data[key] = ("1", expires_at)
                return 1, window_seconds

            current = int(entry[0]) + 1
            expires_at = entry[1] if entry[1] is not None else (now + window_seconds)
            self._data[key] = (str(current), expires_at)
            ttl = max(1, int(expires_at - now) + 1)
            return current, ttl

    async def get_count_and_ttl(self, key: str) -> tuple[int, int]:
        now = time.monotonic()
        with self._lock:
            self._purge_if_expired(key, now)
            entry = self._data.get(key)
            if entry is None:
                return 0, 0
            expires_at = entry[1]
            ttl = max(1, int(expires_at - now) + 1) if expires_at is not None else 0
            return int(entry[0]), ttl

    async def delete(self, key: str) -> None:
        with self._lock:
            self._data.pop(key, None)

    def clear(self) -> None:
        with self._lock:
            self._data.clear()


class UpstashRedisStore:
    """Async Upstash Redis store backed by REST URL & token."""

    def __init__(self, url: str, token: str) -> None:
        self.redis = Redis(url=url, token=token)

    async def get(self, key: str) -> str | None:
        val = await self.redis.get(key)
        return str(val) if val is not None else None

    async def set(
        self, key: str, value: str, *, ex: int | None = None, nx: bool = False
    ) -> bool:
        res = await self.redis.set(key, value, ex=ex, nx=nx if nx else None)
        return bool(res)

    async def incr_with_ttl(self, key: str, window_seconds: int) -> tuple[int, int]:
        count = int(await self.redis.incr(key))
        if count == 1:
            await self.redis.expire(key, window_seconds)
            return count, window_seconds

        ttl = int(await self.redis.ttl(key))
        if ttl < 0:
            await self.redis.expire(key, window_seconds)
            ttl = window_seconds
        return count, max(1, ttl)

    async def get_count_and_ttl(self, key: str) -> tuple[int, int]:
        raw = await self.redis.get(key)
        if raw is None:
            return 0, 0
        ttl = int(await self.redis.ttl(key))
        return int(raw), max(1, ttl) if ttl > 0 else 0

    async def delete(self, key: str) -> None:
        await self.redis.delete(key)
