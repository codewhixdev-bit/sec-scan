import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from app.core.security import SSRFBlockedError, resolve_and_validate_host

MAX_HTML_BYTES = 512 * 1024
USER_AGENT = "SEC-SCAN/2.0 (+https://sec-scan-iota.vercel.app)"


@dataclass
class SafeHttpResponse:
    url: str
    status_code: int
    headers: httpx.Headers
    set_cookies: list[str] = field(default_factory=list)
    body_text: str = ""
    content_type: str = ""
    redirect_chain: list[dict] = field(default_factory=list)
    elapsed_ms: int = 0


async def safe_fetch(
    url: str,
    client: httpx.AsyncClient,
    *,
    max_redirects: int = 6,
    read_body: bool = True,
    max_body_bytes: int = MAX_HTML_BYTES,
) -> SafeHttpResponse:
    """
    Perform an HTTP GET request while checking every hop's destination host
    against the SSRF guard before connecting.
    """
    current_url = url
    redirect_chain: list[dict] = []
    start = time.perf_counter()

    for _ in range(max_redirects + 1):
        parsed = httpx.URL(current_url)
        if parsed.scheme not in ("http", "https") or not parsed.host:
            raise SSRFBlockedError(f"Unsupported or invalid redirect target: {current_url}")

        await resolve_and_validate_host(parsed.host)

        response = await client.get(current_url, follow_redirects=False)

        if response.is_redirect and "location" in response.headers:
            location = response.headers["location"].strip()
            next_url = urljoin(current_url, location)
            redirect_chain.append({
                "from": current_url,
                "to": next_url,
                "status_code": response.status_code,
            })
            current_url = next_url
            continue

        elapsed_ms = int((time.perf_counter() - start) * 1000)
        content_type = response.headers.get("content-type", "")
        set_cookies = response.headers.get_list("set-cookie")

        body_text = ""
        if read_body and response.content:
            raw = response.content[:max_body_bytes]
            encoding = response.encoding or "utf-8"
            body_text = raw.decode(encoding, errors="replace")

        return SafeHttpResponse(
            url=str(response.url),
            status_code=response.status_code,
            headers=response.headers,
            set_cookies=set_cookies,
            body_text=body_text,
            content_type=content_type,
            redirect_chain=redirect_chain,
            elapsed_ms=elapsed_ms,
        )

    raise httpx.TooManyRedirects(f"Exceeded {max_redirects} redirects starting at {url}")


async def trace_http_redirect(
    domain: str,
    client: httpx.AsyncClient,
    *,
    max_hops: int = 5,
) -> dict:
    """
    Probe http://{domain} and trace up to `max_hops` redirects to check if
    HTTP traffic safely redirects to HTTPS and whether it uses permanent codes.
    """
    info = {
        "http_available": False,
        "http_status_code": None,
        "http_final_url": None,
        "http_redirects_to_https": False,
        "permanent_redirect": False,
        "redirect_chain": [],
        "error": None,
    }

    current_url = f"http://{domain}"

    try:
        for hop in range(max_hops + 1):
            parsed = httpx.URL(current_url)
            if parsed.scheme not in ("http", "https") or not parsed.host:
                break

            await resolve_and_validate_host(parsed.host)
            response = await client.get(current_url, follow_redirects=False)

            if hop == 0:
                info["http_available"] = True
                info["http_status_code"] = response.status_code

            if response.is_redirect and "location" in response.headers:
                next_url = urljoin(current_url, response.headers["location"].strip())
                info["redirect_chain"].append({
                    "from": current_url,
                    "to": next_url,
                    "status_code": response.status_code,
                })
                if next_url.lower().startswith("https://"):
                    info["http_redirects_to_https"] = True
                    info["permanent_redirect"] = response.status_code in (301, 308)
                    info["http_final_url"] = next_url
                    break
                current_url = next_url
                continue

            info["http_final_url"] = str(response.url)
            break

    except SSRFBlockedError as exc:
        info["error"] = str(exc)
    except httpx.RequestError as exc:
        info["error"] = str(exc)

    return info
