import json
from datetime import datetime, timezone

from app.core.badge import get_letter_grade
from app.core.store import KeyValueStore

HISTORY_TTL_SECONDS = 90 * 86400  # 90 days
MAX_SNAPSHOTS = 10


def _build_snapshot(scan_result: dict) -> dict:
    findings = scan_result.get("findings") or []
    critical_ids = sorted(
        {
            f.get("id")
            for f in findings
            if f.get("severity") == "critical" and f.get("id")
        }
    )
    warning_ids = sorted(
        {
            f.get("id")
            for f in findings
            if f.get("severity") == "warning" and f.get("id")
        }
    )
    score = scan_result.get("score", 0)
    timestamp = (
        scan_result.get("meta", {}).get("scanned_at")
        or datetime.now(timezone.utc).isoformat()
    )
    return {
        "timestamp": timestamp,
        "score": score,
        "grade": get_letter_grade(score),
        "critical_ids": critical_ids,
        "warning_ids": warning_ids,
    }


def compute_drift_from_history(
    snapshots: list[dict], current_snapshot: dict
) -> dict:
    """Compute score delta, resolved findings, new regressions, and sparkline series."""
    if len(snapshots) <= 1:
        return {
            "previous_score": None,
            "score_delta": 0,
            "resolved_findings": [],
            "new_regressions": [],
            "sparkline": [
                {
                    "timestamp": s["timestamp"],
                    "score": s["score"],
                    "grade": s["grade"],
                }
                for s in snapshots
            ],
        }

    prev = snapshots[-2]
    prev_issues = set(prev.get("critical_ids", [])) | set(prev.get("warning_ids", []))
    curr_issues = set(current_snapshot.get("critical_ids", [])) | set(
        current_snapshot.get("warning_ids", [])
    )

    resolved = sorted(prev_issues - curr_issues)
    regressions = sorted(curr_issues - prev_issues)

    return {
        "previous_score": prev.get("score"),
        "score_delta": round(
            (current_snapshot.get("score", 0) - (prev.get("score") or 0)), 1
        ),
        "resolved_findings": resolved,
        "new_regressions": regressions,
        "sparkline": [
            {
                "timestamp": s["timestamp"],
                "score": s["score"],
                "grade": s["grade"],
            }
            for s in snapshots
        ],
    }


class ScanHistoryStore:
    """Persists last 10 domain scan snapshots in Redis (90-day TTL) and computes drift."""

    def __init__(
        self,
        store: KeyValueStore,
        ttl_seconds: int = HISTORY_TTL_SECONDS,
        max_snapshots: int = MAX_SNAPSHOTS,
    ) -> None:
        self.store = store
        self.ttl_seconds = ttl_seconds
        self.max_snapshots = max_snapshots

    def _key(self, domain: str) -> str:
        return f"history:{domain}"

    async def get_history(self, domain: str) -> list[dict]:
        raw = await self.store.get(self._key(domain))
        if not raw:
            return []
        try:
            data = json.loads(raw)
            return data if isinstance(data, list) else []
        except (json.JSONDecodeError, TypeError):
            return []

    async def record_and_compute_drift(
        self, domain: str, scan_result: dict
    ) -> dict:
        snapshots = await self.get_history(domain)
        current_snap = _build_snapshot(scan_result)
        snapshots.append(current_snap)
        snapshots = snapshots[-self.max_snapshots :]

        await self.store.set(
            self._key(domain),
            json.dumps(snapshots),
            ex=self.ttl_seconds,
        )
        return compute_drift_from_history(snapshots, current_snap)
