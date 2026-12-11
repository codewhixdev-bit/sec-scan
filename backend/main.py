import asyncio
import json

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, field_validator

from app.core.cache import ScanCache
from app.core.config import Settings, get_settings
from app.core.dedup import InFlightDeduplicator
from app.core.rate_limit import DualWindowRateLimiter
from app.core.security import (
    SSRFBlockedError,
    check_blocked_domain,
    get_client_ip,
    validate_domain_syntax,
)
from app.core.store import InMemoryTTLStore, KeyValueStore, UpstashRedisStore
from app.core.turnstile import verify_turnstile_token
from app.services.scan_service import SCAN_PIPELINE_STEPS, run_scan

EXPOSED_RATE_HEADERS = [
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "Retry-After",
]


def _build_store(settings: Settings) -> KeyValueStore:
    if settings.redis_configured:
        return UpstashRedisStore(
            url=settings.upstash_redis_rest_url,
            token=settings.upstash_redis_rest_token,
        )
    return InMemoryTTLStore()


def create_app(
    settings: Settings | None = None,
    store: KeyValueStore | None = None,
) -> FastAPI:
    active_settings = settings or get_settings()
    active_store = store or _build_store(active_settings)

    fastapi_app = FastAPI(
        title="SEC//SCAN API",
        description="Passive domain security diagnostic API",
        version="2.0.0",
        docs_url=None if active_settings.is_production else "/docs",
        redoc_url=None if active_settings.is_production else "/redoc",
        openapi_url=None if active_settings.is_production else "/openapi.json",
    )

    if active_settings.is_production:
        fastapi_app.add_middleware(
            CORSMiddleware,
            allow_origins=active_settings.allowed_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "OPTIONS"],
            allow_headers=["Content-Type"],
            expose_headers=EXPOSED_RATE_HEADERS,
        )
    else:
        fastapi_app.add_middleware(
            CORSMiddleware,
            allow_origins=active_settings.allowed_origins,
            allow_origin_regex=(
                r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"
                r"|^https://sec-scan[a-z0-9-]*\.vercel\.app$"
            ),
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=EXPOSED_RATE_HEADERS,
        )

    fastapi_app.state.settings = active_settings
    fastapi_app.state.store = active_store
    fastapi_app.state.scan_cache = ScanCache(active_store, ttl_seconds=600)
    fastapi_app.state.rate_limiter = DualWindowRateLimiter(active_store)
    fastapi_app.state.dedup = InFlightDeduplicator(active_store)

    class ScanRequest(BaseModel):
        domain: str
        refresh: bool = False
        turnstile_token: str | None = None

        @field_validator("domain")
        @classmethod
        def validate_domain(cls, value: str) -> str:
            return validate_domain_syntax(value)

    def _mark_cached(payload: dict) -> dict:
        cloned = dict(payload)
        meta = dict(payload.get("meta", {}))
        meta["cached"] = True
        cloned["meta"] = meta
        return cloned

    def _sse_event(event_type: str, data: dict) -> str:
        return f"event: {event_type}\ndata: {json.dumps(data)}\n\n"

    @fastapi_app.get("/")
    def home():
        return {"message": "SEC//SCAN API is running", "version": "2.0.0"}

    @fastapi_app.get("/health")
    def health():
        return {"status": "online", "version": "2.0.0"}

    @fastapi_app.post("/api/scans")
    async def create_scan(request_body: ScanRequest, request: Request):
        """Run a complete async SEC//SCAN security scan with Turnstile, Redis rate limits, and dedup."""
        cfg: Settings = fastapi_app.state.settings
        cache: ScanCache = fastapi_app.state.scan_cache
        limiter: DualWindowRateLimiter = fastapi_app.state.rate_limiter
        dedup: InFlightDeduplicator = fastapi_app.state.dedup

        client_ip = get_client_ip(request)
        await verify_turnstile_token(request_body.turnstile_token, client_ip, cfg)

        try:
            check_blocked_domain(request_body.domain)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        await limiter.enforce_burst(client_ip)

        if not request_body.refresh:
            cached = await cache.get(request_body.domain)
            if cached is not None:
                rl_status = await limiter.get_daily_status(client_ip)
                return JSONResponse(
                    content=_mark_cached(cached),
                    headers=rl_status.to_headers(),
                )

        rl_status = await limiter.consume_daily_quota(client_ip)

        async def _execute_and_cache() -> dict:
            res = await run_scan(request_body.domain)
            await cache.set(request_body.domain, res)
            return res

        try:
            result = await dedup.run(request_body.domain, _execute_and_cache)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return JSONResponse(content=result, headers=rl_status.to_headers())

    @fastapi_app.get("/api/scans/stream")
    async def stream_scan(
        request: Request,
        domain: str = Query(..., description="Target domain name"),
        refresh: bool = Query(False, description="Bypass cache"),
        token: str | None = Query(None, description="Cloudflare Turnstile token"),
    ):
        """Stream real-time scan step progress and final result via Server-Sent Events."""
        cfg: Settings = fastapi_app.state.settings
        cache: ScanCache = fastapi_app.state.scan_cache
        limiter: DualWindowRateLimiter = fastapi_app.state.rate_limiter
        dedup: InFlightDeduplicator = fastapi_app.state.dedup

        client_ip = get_client_ip(request)
        await verify_turnstile_token(token, client_ip, cfg)

        try:
            clean_domain = validate_domain_syntax(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        try:
            check_blocked_domain(clean_domain)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        await limiter.enforce_burst(client_ip)

        cached = None if refresh else await cache.get(clean_domain)
        if cached is not None:
            rl_status = await limiter.get_daily_status(client_ip)

            async def cached_event_generator():
                yield _sse_event(
                    "init",
                    {
                        "domain": clean_domain,
                        "steps": [
                            {"id": sid, "label": lbl}
                            for sid, lbl in SCAN_PIPELINE_STEPS
                        ],
                    },
                )
                for sid, lbl in SCAN_PIPELINE_STEPS:
                    yield _sse_event(
                        "step", {"id": sid, "label": lbl, "status": "completed"}
                    )
                yield _sse_event("complete", _mark_cached(cached))

            return StreamingResponse(
                cached_event_generator(),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Accel-Buffering": "no",
                    **rl_status.to_headers(),
                },
            )

        rl_status = await limiter.consume_daily_quota(client_ip)

        async def event_generator():
            yield _sse_event(
                "init",
                {
                    "domain": clean_domain,
                    "steps": [
                        {"id": sid, "label": lbl}
                        for sid, lbl in SCAN_PIPELINE_STEPS
                    ],
                },
            )

            queue: asyncio.Queue[tuple[str, dict]] = asyncio.Queue()

            async def on_progress(step_id: str, label: str, status: str) -> None:
                await queue.put(
                    ("step", {"id": step_id, "label": label, "status": status})
                )

            async def _execute_and_cache() -> dict:
                res = await run_scan(clean_domain, on_progress=on_progress)
                await cache.set(clean_domain, res)
                return res

            async def _worker() -> None:
                try:
                    result = await dedup.run(clean_domain, _execute_and_cache)
                    # If dedup awaited a sibling scan, ensure steps show completed
                    for sid, lbl in SCAN_PIPELINE_STEPS:
                        await queue.put(
                            ("step", {"id": sid, "label": lbl, "status": "completed"})
                        )
                    await queue.put(("complete", result))
                except (SSRFBlockedError, ValueError) as exc:
                    await queue.put(("scan_error", {"message": str(exc)}))
                except Exception as exc:
                    await queue.put(("scan_error", {"message": f"Scan failed: {exc}"}))

            task = asyncio.create_task(_worker())

            try:
                while True:
                    if await request.is_disconnected():
                        task.cancel()
                        break
                    event_type, payload = await queue.get()
                    yield _sse_event(event_type, payload)
                    if event_type in ("complete", "scan_error"):
                        break
            finally:
                if not task.done():
                    task.cancel()

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
                **rl_status.to_headers(),
            },
        )

    return fastapi_app


app = create_app()
