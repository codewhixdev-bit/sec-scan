import httpx

from app.core.security import SSRFBlockedError
from app.scanners.http_client import SafeHttpResponse, safe_fetch, trace_http_redirect


async def check_https(
    domain: str,
    client: httpx.AsyncClient | None = None,
    https_response: SafeHttpResponse | None = None,
    http_trace: dict | None = None,
) -> dict:
    """
    Check HTTPS availability and whether HTTP cleanly redirects to HTTPS.
    Accepts pre-fetched `https_response` and `http_trace` when run via scan_service.
    """
    result = {
        "check": "https",
        "https_available": False,
        "http_available": False,
        "http_redirects_to_https": False,
        "permanent_redirect": False,
        "https_status_code": None,
        "http_status_code": None,
        "https_final_url": None,
        "http_final_url": None,
        "redirect_chain": [],
        "response_time_ms": None,
        "error": None,
    }

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=10.0)

    try:
        if https_response is not None:
            result["https_available"] = True
            result["https_status_code"] = https_response.status_code
            result["https_final_url"] = https_response.url
            result["response_time_ms"] = https_response.elapsed_ms
        else:
            try:
                resp = await safe_fetch(f"https://{domain}", client)
                result["https_available"] = True
                result["https_status_code"] = resp.status_code
                result["https_final_url"] = resp.url
                result["response_time_ms"] = resp.elapsed_ms
            except (httpx.RequestError, SSRFBlockedError, ValueError) as exc:
                result["error"] = str(exc)

        if http_trace is None:
            http_trace = await trace_http_redirect(domain, client)

        result["http_available"] = http_trace["http_available"]
        result["http_status_code"] = http_trace["http_status_code"]
        result["http_final_url"] = http_trace["http_final_url"]
        result["http_redirects_to_https"] = http_trace["http_redirects_to_https"]
        result["permanent_redirect"] = http_trace["permanent_redirect"]
        result["redirect_chain"] = http_trace["redirect_chain"]
    finally:
        if owns_client:
            await client.aclose()

    return result
