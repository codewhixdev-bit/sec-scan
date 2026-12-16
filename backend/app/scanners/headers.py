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


def detect_waf_challenge(
    status_code: int | None,
    headers: httpx.Headers | dict,
    body_text: str = "",
) -> dict:
    """
    Detect edge WAF / bot-challenge interstitial pages (Cloudflare, Akamai, AWS WAF)
    that intercept automated HTTP probes with 403/503 challenge responses.
    """
    h_low = {str(k).lower(): str(v) for k, v in headers.items()}
    server = h_low.get("server", "").lower()
    body_low = (body_text or "").lower()

    provider: str | None = None
    signal: str | None = None

    if h_low.get("cf-mitigated"):
        provider = "Cloudflare"
        signal = f"cf-mitigated: {h_low['cf-mitigated']}"
    elif status_code in (403, 503) and (
        "cloudflare" in server or "cf-ray" in h_low
    ) and (
        "just a moment" in body_low
        or "enable javascript and cookies to continue" in body_low
        or "cf_chl_opt" in body_low
        or "challenge-platform" in body_low
    ):
        provider = "Cloudflare"
        signal = "Cloudflare challenge interstitial ('Just a moment...')"
    elif h_low.get("x-amzn-waf-action") or any(
        k.startswith("x-amzn-waf-") for k in h_low
    ):
        provider = "AWS WAF"
        action = h_low.get("x-amzn-waf-action", "challenge")
        signal = f"x-amzn-waf-action: {action}"
    elif status_code in (403, 503, 202, 405) and (
        "awswaf" in body_low
        or ("x-amzn-errortype" in h_low and "captcha" in body_low)
    ):
        provider = "AWS WAF"
        signal = "AWS WAF captcha/challenge body"
    elif status_code in (403, 503) and (
        "reference #" in body_low
        or "errors.edgesuite.net" in body_low
        or ("akamai" in server and "access denied" in body_low)
    ):
        provider = "Akamai"
        signal = "Akamai Edge Reference # block page"

    return {
        "waf_challenge_detected": provider is not None,
        "waf_provider": provider,
        "waf_status_code": status_code if provider is not None else None,
        "waf_signal": signal,
    }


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
        "waf_challenge_detected": False,
        "waf_challenge": {
            "waf_challenge_detected": False,
            "waf_provider": None,
            "waf_status_code": None,
            "waf_signal": None,
        },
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
        cdn_list = _detect_cdn_waf(https_response.headers)
        waf_info = detect_waf_challenge(
            https_response.status_code,
            https_response.headers,
            https_response.body_text,
        )
        if waf_info["waf_provider"] and waf_info["waf_provider"] not in cdn_list:
            cdn_list.append(waf_info["waf_provider"])
        result["cdn_waf"] = cdn_list
        result["waf_challenge"] = waf_info
        result["waf_challenge_detected"] = waf_info["waf_challenge_detected"]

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
