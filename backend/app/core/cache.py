import json
from typing import Any

from app.core.store import KeyValueStore

SCAN_CACHE_TTL_SECONDS = 600


class ScanCache:
    """Async scan result cache backed by Upstash Redis or in-memory TTL store."""

    def __init__(
        self,
        store: KeyValueStore,
        ttl_seconds: int = SCAN_CACHE_TTL_SECONDS,
    ) -> None:
        self.store = store
        self.ttl_seconds = ttl_seconds

    def _key(self, domain: str) -> str:
        return f"cache:scan:{domain}"

    async def get(self, domain: str) -> dict[str, Any] | None:
        raw = await self.store.get(self._key(domain))
        if raw is None:
            return None
        try:
            data = json.loads(raw)
            return data if isinstance(data, dict) else None
        except (json.JSONDecodeError, TypeError):
            return None

    async def set(self, domain: str, payload: dict[str, Any]) -> None:
        await self.store.set(
            self._key(domain),
            json.dumps(payload),
            ex=self.ttl_seconds,
        )
