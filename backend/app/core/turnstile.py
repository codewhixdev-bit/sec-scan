import httpx
from fastapi import HTTPException

from app.core.config import Settings

TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


async def verify_turnstile_token(
    token: str | None,
    client_ip: str,
    settings: Settings,
) -> None:
    """
    Verify a Cloudflare Turnstile token via Siteverify.
    Bypassed ONLY when ENV == "dev" and TURNSTILE_SECRET_KEY is unset.
    Fails closed with HTTP 403 on missing/invalid tokens or verification errors.
    """
    if settings.env == "dev" and not settings.turnstile_secret_key:
        return

    if not settings.turnstile_secret_key:
        raise HTTPException(
            status_code=403,
            detail="Turnstile verification failed: server secret is not configured",
        )

    if not isinstance(token, str) or not token.strip() or len(token) > 2048:
        raise HTTPException(
            status_code=403,
            detail="Turnstile verification required",
        )

    form_data = {
        "secret": settings.turnstile_secret_key,
        "response": token.strip(),
    }
    if client_ip and client_ip != "unknown":
        form_data["remoteip"] = client_ip

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                TURNSTILE_VERIFY_URL,
                data=form_data,
                headers={"Content-Type": "application/x-www-form-urlencoded"},
            )
            if resp.status_code != 200:
                raise HTTPException(
                    status_code=403,
                    detail="Turnstile verification failed",
                )
            payload = resp.json()
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(
            status_code=403,
            detail="Turnstile verification failed",
        ) from exc

    if not isinstance(payload, dict) or payload.get("success") is not True:
        raise HTTPException(
            status_code=403,
            detail="Turnstile verification failed",
        )
