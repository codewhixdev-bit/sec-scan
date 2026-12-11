import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from app.core.store import KeyValueStore

LOCK_TTL_SECONDS = 30


class InFlightDeduplicator:
    """
    Deduplicates concurrent uncached scans for the same domain so multiple
    callers await a single outbound scan execution.
    """

    def __init__(self, store: KeyValueStore | None = None) -> None:
        self._store = store
        self._guard = asyncio.Lock()
        self._in_flight: dict[str, asyncio.Future[Any]] = {}

    async def run(
        self,
        domain: str,
        coro_factory: Callable[[], Awaitable[dict[str, Any]]],
    ) -> dict[str, Any]:
        is_owner = False
        async with self._guard:
            existing = self._in_flight.get(domain)
            if existing is None:
                loop = asyncio.get_running_loop()
                future: asyncio.Future[Any] = loop.create_future()
                self._in_flight[domain] = future
                is_owner = True
            else:
                future = existing

        if not is_owner:
            return await asyncio.shield(future)

        lock_key = f"lock:scan:{domain}"
        acquired_redis_lock = False
        try:
            if self._store is not None:
                acquired_redis_lock = await self._store.set(
                    lock_key, "1", ex=LOCK_TTL_SECONDS, nx=True
                )
            result = await coro_factory()
            if not future.done():
                future.set_result(result)
            return result
        except BaseException as exc:
            if not future.done():
                future.set_exception(exc)
            raise
        finally:
            if acquired_redis_lock and self._store is not None:
                try:
                    await self._store.delete(lock_key)
                except Exception:
                    pass
            async with self._guard:
                if self._in_flight.get(domain) is future:
                    del self._in_flight[domain]
