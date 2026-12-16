import re

import httpx

from app.core.security import SSRFBlockedError
from app.scanners.headers import detect_waf_challenge
from app.scanners.http_client import SafeHttpResponse, safe_fetch, trace_http_redirect


def parse_alt_svc(alt_svc_header: str | None) -> dict:
    """Parse Alt-Svc header to detect advertised HTTP/3 / QUIC endpoints."""
    if not alt_svc_header:
        return {"present": False, "raw": None, "http3_supported": False, "h3_endpoints": []}

    h3_matches = re.findall(r'(h3(?:-\d+)?)\s*=\s*"([^"]+)"', alt_svc_header, re.IGNORECASE)
    endpoints = [f"{proto}={target}" for proto, target in h3_matches]
    return {
        "present": True,
        "raw": alt_svc_header,
        "http3_supported": len(endpoints) > 0,
        "h3_endpoints": endpoints,
    }


async def check_https(
    domain: str,
    client: httpx.AsyncClient | None = None,
    https_response: SafeHttpResponse | None = None,
    http_trace: dict | None = None,
) -> dict:
    """
    Check HTTPS availability, HTTP->HTTPS redirect chain, and Alt-Svc HTTP/3 support.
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
        "alt_svc": None,
        "http3_supported": False,
        "h3_endpoints": [],
        "waf_challenge_detected": False,
        "waf_provider": None,
        "waf_signal": None,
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
            alt_info = parse_alt_svc(https_response.headers.get("alt-svc"))
            result["alt_svc"] = alt_info["raw"]
            result["http3_supported"] = alt_info["http3_supported"]
            result["h3_endpoints"] = alt_info["h3_endpoints"]
            waf_info = detect_waf_challenge(
                https_response.status_code,
                https_response.headers,
                https_response.body_text,
            )
            result["waf_challenge_detected"] = waf_info["waf_challenge_detected"]
            result["waf_provider"] = waf_info["waf_provider"]
            result["waf_signal"] = waf_info["waf_signal"]
        else:
            try:
                resp = await safe_fetch(f"https://{domain}", client)
                result["https_available"] = True
                result["https_status_code"] = resp.status_code
                result["https_final_url"] = resp.url
                result["response_time_ms"] = resp.elapsed_ms
                alt_info = parse_alt_svc(resp.headers.get("alt-svc"))
                result["alt_svc"] = alt_info["raw"]
                result["http3_supported"] = alt_info["http3_supported"]
                result["h3_endpoints"] = alt_info["h3_endpoints"]
                waf_info = detect_waf_challenge(
                    resp.status_code,
                    resp.headers,
                    resp.body_text,
                )
                result["waf_challenge_detected"] = waf_info["waf_challenge_detected"]
                result["waf_provider"] = waf_info["waf_provider"]
                result["waf_signal"] = waf_info["waf_signal"]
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
