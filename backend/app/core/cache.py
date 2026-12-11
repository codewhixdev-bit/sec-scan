import time
from collections import OrderedDict
from threading import Lock
from typing import Any


class ScanCache:
    """Thread-safe in-memory TTL cache for completed domain scan results."""

    def __init__(self, ttl_seconds: int = 600, max_entries: int = 200) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._store: OrderedDict[str, tuple[float, dict[str, Any]]] = OrderedDict()
        self._lock = Lock()

    def get(self, domain: str) -> dict[str, Any] | None:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(domain)
            if entry is None:
                return None

            expires_at, payload = entry
            if now >= expires_at:
                del self._store[domain]
                return None

            self._store.move_to_end(domain)
            return payload

    def set(self, domain: str, payload: dict[str, Any]) -> None:
        now = time.monotonic()
        with self._lock:
            if domain in self._store:
                self._store.move_to_end(domain)
            self._store[domain] = (now + self.ttl_seconds, payload)
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()
