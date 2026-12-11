import re
from http.cookies import SimpleCookie

import httpx

from app.core.security import SSRFBlockedError
from app.scanners.http_client import SafeHttpResponse, safe_fetch

SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "x-frame-options",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "cross-origin-embedder-policy",
]

DISCLOSURE_HEADERS = [
    "server",
    "x-powered-by",
    "x-aspnet-version",
    "x-aspnetmvc-version",
    "x-generator",
]


def _parse_hsts(value: str | None) -> dict:
    if not value:
        return {"present": False, "max_age": None, "include_subdomains": False, "preload": False}

    match = re.search(r"max-age\s*=\s*(\d+)", value, re.IGNORECASE)
    max_age = int(match.group(1)) if match else None
    lower = value.lower()
    return {
        "present": True,
        "max_age": max_age,
        "include_subdomains": "includesubdomains" in lower,
        "preload": "preload" in lower,
    }


def _parse_csp(value: str | None) -> dict:
    if not value:
        return {
            "present": False,
            "unsafe_inline": False,
            "unsafe_eval": False,
            "wildcard_source": False,
            "has_frame_ancestors": False,
            "directives": [],
        }

    directives = [d.strip() for d in value.split(";") if d.strip()]
    lower = value.lower()

    wildcard_source = False
    has_frame_ancestors = False
    for directive in directives:
        parts = directive.lower().split()
        if not parts:
            continue
        name = parts[0]
        if name == "frame-ancestors":
            has_frame_ancestors = True
        if name in ("default-src", "script-src", "style-src", "object-src") and "*" in parts[1:]:
            wildcard_source = True

    return {
        "present": True,
        "unsafe_inline": "'unsafe-inline'" in lower,
        "unsafe_eval": "'unsafe-eval'" in lower,
        "wildcard_source": wildcard_source,
        "has_frame_ancestors": has_frame_ancestors,
        "directives": [d.split()[0].lower() for d in directives if d.split()],
    }


def _parse_cookies(set_cookies: list[str]) -> list[dict]:
    parsed: list[dict] = []
    for raw in set_cookies:
        lower = raw.lower()
        name = raw.split("=", 1)[0].strip() if "=" in raw else "cookie"
        # Try SimpleCookie for accurate name extraction
        try:
            sc = SimpleCookie()
            sc.load(raw)
            if sc:
                name = next(iter(sc.keys()))
        except Exception:
            pass

        samesite = None
        ss_match = re.search(r"samesite\s*=\s*(strict|lax|none)", lower)
        if ss_match:
            samesite = ss_match.group(1)

        parsed.append({
            "name": name,
            "secure": "; secure" in lower or lower.endswith("secure") or bool(re.search(r";\s*secure\b", lower)),
            "httponly": bool(re.search(r";\s*httponly\b", lower)),
            "samesite": samesite,
        })
    return parsed


def _detect_cdn_waf(headers: httpx.Headers) -> list[str]:
    providers: list[str] = []
    server = headers.get("server", "").lower()
    if "cloudflare" in server or headers.get("cf-ray"):
        providers.append("Cloudflare")
    if headers.get("x-vercel-id") or "vercel" in server:
        providers.append("Vercel")
    if headers.get("x-amz-cf-id") or "cloudfront" in headers.get("via", "").lower():
        providers.append("AWS CloudFront")
    if headers.get("x-served-by") and "fastly" in headers.get("via", "").lower():
        providers.append("Fastly")
    if "akamai" in server or headers.get("x-akamai-transformed"):
        providers.append("Akamai")
    if headers.get("x-nf-request-id") or "netlify" in server:
        providers.append("Netlify")
    return providers


async def check_headers(
    domain: str,
    client: httpx.AsyncClient | None = None,
    https_response: SafeHttpResponse | None = None,
) -> dict:
    """
    Analyze HTTP security headers, cookie attributes, cross-origin isolation,
    and server technology/information disclosure.
    """
    result = {
        "check": "headers",
        "available": False,
        "status_code": None,
        "final_url": None,
        "headers": {},
        "parsed": {},
        "cookies": [],
        "disclosure": {},
        "cdn_waf": [],
        "cors": {},
        "error": None,
    }

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=10.0)

    try:
        if https_response is None:
            https_response = await safe_fetch(
                f"https://{domain}",
                client,
                extra_headers={"Origin": "https://untrusted-origin.example"},
            )

        result["available"] = True
        result["status_code"] = https_response.status_code
        result["final_url"] = https_response.url

        for header_name in SECURITY_HEADERS:
            value = https_response.headers.get(header_name)
            result["headers"][header_name] = {
                "present": value is not None,
                "value": value,
            }

        result["parsed"] = {
            "hsts": _parse_hsts(https_response.headers.get("strict-transport-security")),
            "csp": _parse_csp(https_response.headers.get("content-security-policy")),
        }

        result["cookies"] = _parse_cookies(https_response.set_cookies)

        acao = https_response.headers.get("access-control-allow-origin")
        acac = https_response.headers.get("access-control-allow-credentials")
        cache_ctrl = https_response.headers.get("cache-control", "")
        www_auth = https_response.headers.get("www-authenticate")
        result["cors"] = {
            "origin_sent": "https://untrusted-origin.example",
            "access_control_allow_origin": acao,
            "access_control_allow_credentials": acac,
            "has_sensitive_context": bool(
                https_response.set_cookies
                or www_auth
                or "private" in cache_ctrl.lower()
                or "no-store" in cache_ctrl.lower()
            ),
            "raw_headers": {
                k: v
                for k, v in https_response.headers.items()
                if k.lower().startswith("access-control-")
            },
        }

        disclosure = {}
        for h_name in DISCLOSURE_HEADERS:
            val = https_response.headers.get(h_name)
            if val is not None:
                disclosure[h_name] = val
        result["disclosure"] = disclosure
        result["cdn_waf"] = _detect_cdn_waf(https_response.headers)

    except SSRFBlockedError as exc:
        result["error"] = str(exc)
    except httpx.TimeoutException:
        result["error"] = "Connection timed out while retrieving HTTP headers."
    except httpx.ConnectError:
        result["error"] = "Could not connect to the website over HTTPS."
    except httpx.HTTPError as error:
        result["error"] = f"HTTP request failed: {error}"
    except Exception as error:
        result["error"] = f"Unexpected error: {error}"
    finally:
        if owns_client:
            await client.aclose()

    return result
