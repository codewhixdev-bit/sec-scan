import asyncio
import json

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, field_validator

from app.core.cache import ScanCache
from app.core.rate_limit import RateLimiter
from app.core.security import SSRFBlockedError, validate_domain_syntax
from app.services.scan_service import SCAN_PIPELINE_STEPS, run_scan

# ==================================================
# FASTAPI APP & SERVICES
# ==================================================

app = FastAPI(
    title="SEC//SCAN API",
    description="Passive domain security diagnostic API",
    version="2.0.0",
)

scan_cache = ScanCache(ttl_seconds=600, max_entries=200)
rate_limiter = RateLimiter(max_requests=20, window_seconds=60)

# ==================================================
# CORS
# ==================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://sec-scan.codewhix.lol",
        "https://www.sec-scan.codewhix.lol",
        "https://sec-scan-iota.vercel.app",
    ],
    allow_origin_regex=(
        r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"
        r"|^https://sec-scan[a-z0-9-]*\.vercel\.app$"
        r"|^https://([a-z0-9-]+\.)?codewhix\.lol$"
    ),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==================================================
# REQUEST MODEL & HELPERS
# ==================================================

class ScanRequest(BaseModel):
    domain: str
    refresh: bool = False

    @field_validator("domain")
    @classmethod
    def validate_domain(cls, value: str) -> str:
        return validate_domain_syntax(value)


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def _enforce_rate_limit(request: Request) -> None:
    allowed, retry_after = rate_limiter.check(_client_ip(request))
    if not allowed:
        raise HTTPException(
            status_code=429,
            detail=f"Rate limit exceeded. Try again in {retry_after}s.",
            headers={"Retry-After": str(retry_after)},
        )


def _mark_cached(payload: dict) -> dict:
    cloned = dict(payload)
    meta = dict(payload.get("meta", {}))
    meta["cached"] = True
    cloned["meta"] = meta
    return cloned


def _sse_event(event_type: str, data: dict) -> str:
    return f"event: {event_type}\ndata: {json.dumps(data)}\n\n"


# ==================================================
# ROUTES
# ==================================================

@app.get("/")
def home():
    return {"message": "SEC//SCAN API is running", "version": "2.0.0"}


@app.get("/health")
def health():
    return {"status": "online", "version": "2.0.0"}


@app.post("/api/scans")
async def create_scan(request_body: ScanRequest, request: Request):
    """Run a complete async SEC//SCAN security scan with caching & SSRF protection."""
    _enforce_rate_limit(request)

    if not request_body.refresh:
        cached = scan_cache.get(request_body.domain)
        if cached is not None:
            return _mark_cached(cached)

    try:
        result = await run_scan(request_body.domain)
    except SSRFBlockedError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    scan_cache.set(request_body.domain, result)
    return result


@app.get("/api/scans/stream")
async def stream_scan(
    request: Request,
    domain: str = Query(..., description="Target domain name"),
    refresh: bool = Query(False, description="Bypass cache"),
):
    """Stream real-time scan step progress and final result via Server-Sent Events."""
    try:
        clean_domain = validate_domain_syntax(domain)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    _enforce_rate_limit(request)

    async def event_generator():
        yield _sse_event("init", {
            "domain": clean_domain,
            "steps": [{"id": sid, "label": lbl} for sid, lbl in SCAN_PIPELINE_STEPS],
        })

        if not refresh:
            cached = scan_cache.get(clean_domain)
            if cached is not None:
                for sid, lbl in SCAN_PIPELINE_STEPS:
                    yield _sse_event("step", {"id": sid, "label": lbl, "status": "completed"})
                yield _sse_event("complete", _mark_cached(cached))
                return

        queue: asyncio.Queue[tuple[str, dict]] = asyncio.Queue()

        async def on_progress(step_id: str, label: str, status: str) -> None:
            await queue.put(("step", {"id": step_id, "label": label, "status": status}))

        async def _worker() -> None:
            try:
                result = await run_scan(clean_domain, on_progress=on_progress)
                scan_cache.set(clean_domain, result)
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
        },
    )
