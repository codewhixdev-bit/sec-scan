import asyncio
import hmac
import json
import re

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response, StreamingResponse
from pydantic import BaseModel, Field, field_validator

from app.core.badge import get_letter_grade, render_security_badge_svg
from app.core.cache import ScanCache
from app.core.config import Settings, get_settings
from app.core.dedup import InFlightDeduplicator
from app.core.history import ScanHistoryStore
from app.core.rate_limit import DualWindowRateLimiter
from app.core.security import (
    SSRFBlockedError,
    check_blocked_domain,
    get_client_ip,
    validate_domain_syntax,
)
from app.core.signing import AuditSigner, ProofRegistry
from app.core.store import InMemoryTTLStore, KeyValueStore, UpstashRedisStore
from app.core.turnstile import verify_turnstile_token
from app.services.scan_service import SCAN_PIPELINE_STEPS, run_scan

EXPOSED_RATE_HEADERS = [
    "X-RateLimit-Limit",
    "X-RateLimit-Remaining",
    "X-RateLimit-Reset",
    "Retry-After",
]

DEV_ORIGIN_REGEX = (
    r"^https?://(localhost|127\.0\.0\.1)(:\d+)?$"
    r"|^https://sec-scan[a-z0-9-]*\.vercel\.app$"
)
_DEV_ORIGIN_PATTERN = re.compile(DEV_ORIGIN_REGEX)


def _cors_headers_for_request(request: Request, settings: Settings) -> dict[str, str]:
    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if not origin:
        return {}
    allowed = origin in settings.allowed_origins or (
        not settings.is_production and bool(_DEV_ORIGIN_PATTERN.match(origin))
    )
    if not allowed:
        return {}
    return {
        "Access-Control-Allow-Origin": origin,
        "Access-Control-Expose-Headers": ", ".join(EXPOSED_RATE_HEADERS),
        "Vary": "Origin",
    }


def _build_store(settings: Settings) -> KeyValueStore:
    if settings.redis_configured:
        return UpstashRedisStore(
            url=settings.upstash_redis_rest_url,
            token=settings.upstash_redis_rest_token,
        )
    return InMemoryTTLStore()


def _is_valid_ci_api_key(provided: str | None, valid_keys: list[str]) -> bool:
    if not provided or not valid_keys:
        return False
    return any(hmac.compare_digest(provided.strip(), k) for k in valid_keys)


def create_app(
    settings: Settings | None = None,
    store: KeyValueStore | None = None,
) -> FastAPI:
    active_settings = settings or get_settings()
    active_store = store or _build_store(active_settings)

    fastapi_app = FastAPI(
        title="SEC//SCAN API",
        description="Passive domain security diagnostic API",
        version="4.1.0",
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
            allow_headers=["Content-Type", "X-API-Key"],
            expose_headers=EXPOSED_RATE_HEADERS,
        )
    else:
        fastapi_app.add_middleware(
            CORSMiddleware,
            allow_origins=active_settings.allowed_origins,
            allow_origin_regex=DEV_ORIGIN_REGEX,
            allow_credentials=False,
            allow_methods=["*"],
            allow_headers=["*"],
            expose_headers=EXPOSED_RATE_HEADERS,
        )

    fastapi_app.state.settings = active_settings
    fastapi_app.state.store = active_store
    fastapi_app.state.scan_cache = ScanCache(active_store, ttl_seconds=600)
    fastapi_app.state.history_store = ScanHistoryStore(active_store)
    fastapi_app.state.rate_limiter = DualWindowRateLimiter(active_store)
    fastapi_app.state.dedup = InFlightDeduplicator(active_store)
    fastapi_app.state.signer = AuditSigner(active_settings.audit_signing_private_key)
    fastapi_app.state.proof_registry = ProofRegistry(active_store)

    async def _error_headers(
        request: Request, extra: dict[str, str] | None = None
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        try:
            rl_status = await fastapi_app.state.rate_limiter.get_daily_status(
                get_client_ip(request)
            )
            headers.update(rl_status.to_headers())
        except Exception:
            pass
        if extra:
            headers.update(extra)
        headers.update(_cors_headers_for_request(request, active_settings))
        return headers

    @fastapi_app.exception_handler(HTTPException)
    async def cors_http_exception_handler(request: Request, exc: HTTPException):
        headers = await _error_headers(
            request, dict(exc.headers) if exc.headers else None
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={"detail": exc.detail},
            headers=headers,
        )

    @fastapi_app.exception_handler(Exception)
    async def cors_unhandled_exception_handler(request: Request, exc: Exception):
        headers = await _error_headers(request)
        detail = (
            "Internal server error"
            if active_settings.is_production
            else f"Internal server error: {exc}"
        )
        return JSONResponse(
            status_code=500,
            content={"detail": detail},
            headers=headers,
        )

    class ScanRequest(BaseModel):
        domain: str
        refresh: bool = False
        turnstile_token: str | None = None

        @field_validator("domain")
        @classmethod
        def validate_domain(cls, value: str) -> str:
            return validate_domain_syntax(value)

    class CIGateRequest(BaseModel):
        domain: str
        min_score: int = Field(default=80, ge=0, le=100)
        fail_on_critical: bool = True
        refresh: bool = False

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

    async def _run_record_and_cache(domain: str, on_progress=None) -> dict:
        cache: ScanCache = fastapi_app.state.scan_cache
        history_store: ScanHistoryStore = fastapi_app.state.history_store
        signer: AuditSigner = fastapi_app.state.signer
        proof_registry: ProofRegistry = fastapi_app.state.proof_registry
        res = await run_scan(domain, on_progress=on_progress)
        res["drift"] = await history_store.record_and_compute_drift(domain, res)
        res["verification"] = signer.sign_report(res)
        await proof_registry.register(
            domain,
            res.get("score", 0),
            get_letter_grade(res.get("score", 0)),
            res["verification"],
        )
        await cache.set(domain, res)
        return res

    @fastapi_app.get("/")
    def home():
        return {"message": "SEC//SCAN API is running", "version": "4.1.0"}

    @fastapi_app.get("/health")
    async def health(request: Request):
        limiter: DualWindowRateLimiter = fastapi_app.state.rate_limiter
        client_ip = get_client_ip(request)
        rl_status = await limiter.get_daily_status(client_ip)
        return JSONResponse(
            content={
                "status": "online",
                "version": "4.1.0",
                "quota": {
                    "limit": rl_status.limit,
                    "remaining": rl_status.remaining,
                    "reset_at": rl_status.reset_at_iso,
                },
                "signing_algorithm": "Ed25519",
            },
            headers=rl_status.to_headers(),
        )

    @fastapi_app.get("/.well-known/sec-scan-signing-key.pem")
    def get_signing_public_key():
        signer: AuditSigner = fastapi_app.state.signer
        return Response(
            content=signer.public_key_pem(),
            media_type="application/x-pem-file",
            headers={"Cache-Control": "public, max-age=3600"},
        )

    @fastapi_app.post("/api/verify")
    async def verify_signed_report(payload: dict):
        signer: AuditSigner = fastapi_app.state.signer
        proof_registry: ProofRegistry = fastapi_app.state.proof_registry
        res = signer.verify_report(payload)
        verification = payload.get("verification") if isinstance(payload.get("verification"), dict) else {}
        claimed_sha = str(verification.get("payload_sha256", ""))
        hash_matches_claim = bool(res["sha256"]) and res["sha256"] == claimed_sha

        reg_entry = await proof_registry.lookup(res["sha256"]) if hash_matches_claim else None
        registered = reg_entry is not None
        raw_score = (reg_entry or {}).get("score", payload.get("score", 0))
        score_int = int(round(raw_score)) if isinstance(raw_score, (int, float)) else 0
        grade = (reg_entry or {}).get("grade") or get_letter_grade(score_int)

        return {
            "valid": bool(res["valid"]),
            "registered": registered,
            "domain": (reg_entry or {}).get("domain") or res.get("domain") or "",
            "score": score_int,
            "grade": grade,
            "issued_at": (reg_entry or {}).get("issued_at") or res.get("issued_at") or "",
            "sha256": res.get("sha256", ""),
        }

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

        try:
            result = await dedup.run(
                request_body.domain,
                lambda: _run_record_and_cache(request_body.domain),
            )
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

            async def _worker() -> None:
                try:
                    result = await dedup.run(
                        clean_domain,
                        lambda: _run_record_and_cache(
                            clean_domain, on_progress=on_progress
                        ),
                    )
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

    @fastapi_app.post("/api/ci/check")
    async def ci_security_gate(request_body: CIGateRequest, request: Request):
        """
        CI/CD Security Gate endpoint.
        Bypasses IP rate limits when X-API-Key matches CI_API_KEYS.
        Returns HTTP 200 on pass or HTTP 422 on gate failure.
        """
        cfg: Settings = fastapi_app.state.settings
        cache: ScanCache = fastapi_app.state.scan_cache
        limiter: DualWindowRateLimiter = fastapi_app.state.rate_limiter
        dedup: InFlightDeduplicator = fastapi_app.state.dedup

        try:
            check_blocked_domain(request_body.domain)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        api_key = request.headers.get("x-api-key")
        bypass_rate_limit = _is_valid_ci_api_key(api_key, cfg.ci_api_keys)
        client_ip = get_client_ip(request)

        if not bypass_rate_limit:
            await limiter.enforce_burst(client_ip)

        result = None if request_body.refresh else await cache.get(request_body.domain)
        if result is None:
            if not bypass_rate_limit:
                await limiter.consume_daily_quota(client_ip)
            try:
                result = await dedup.run(
                    request_body.domain,
                    lambda: _run_record_and_cache(request_body.domain),
                )
            except SSRFBlockedError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
            except ValueError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc

        score = result.get("score", 0)
        grade = get_letter_grade(score)
        critical_count = int(result.get("summary", {}).get("critical", 0))

        blocking_reasons: list[str] = []
        if score < request_body.min_score:
            blocking_reasons.append(
                f"Security score {score} is below minimum threshold {request_body.min_score}"
            )
        if request_body.fail_on_critical and critical_count > 0:
            blocking_reasons.append(
                f"Detected {critical_count} critical security finding(s)"
            )

        passed = len(blocking_reasons) == 0
        payload = {
            "passed": passed,
            "score": score,
            "grade": grade,
            "critical_count": critical_count,
            "blocking_reasons": blocking_reasons,
            "report_url": f"https://sec-scan.codewhix.lol/?domain={request_body.domain}",
        }
        return JSONResponse(content=payload, status_code=200 if passed else 422)

    @fastapi_app.get("/api/badge/{domain}.svg")
    async def get_security_badge(domain: str, request: Request):
        """
        Return a cacheable monochrome/terminal SVG badge for the target domain.
        Serves cached scan scores directly; runs a rate-limited scan on cache miss
        or returns an UNSCANNED badge if rate-limited.
        """
        cache: ScanCache = fastapi_app.state.scan_cache
        limiter: DualWindowRateLimiter = fastapi_app.state.rate_limiter
        dedup: InFlightDeduplicator = fastapi_app.state.dedup

        try:
            clean_domain = validate_domain_syntax(domain)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        try:
            check_blocked_domain(clean_domain)
        except SSRFBlockedError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        badge_headers = {"Cache-Control": "public, max-age=3600"}

        cached = await cache.get(clean_domain)
        if cached is not None:
            svg = render_security_badge_svg(clean_domain, cached.get("score"))
            return Response(
                content=svg,
                media_type="image/svg+xml",
                headers=badge_headers,
            )

        client_ip = get_client_ip(request)
        try:
            await limiter.enforce_burst(client_ip)
            await limiter.consume_daily_quota(client_ip)
        except HTTPException as exc:
            if exc.status_code == 429:
                svg = render_security_badge_svg(clean_domain, unscanned=True)
                return Response(
                    content=svg,
                    media_type="image/svg+xml",
                    headers=badge_headers,
                )
            raise

        try:
            result = await dedup.run(
                clean_domain,
                lambda: _run_record_and_cache(clean_domain),
            )
            svg = render_security_badge_svg(clean_domain, result.get("score"))
        except (SSRFBlockedError, ValueError):
            svg = render_security_badge_svg(clean_domain, unscanned=True)

        return Response(
            content=svg,
            media_type="image/svg+xml",
            headers=badge_headers,
        )

    return fastapi_app


app = create_app()
