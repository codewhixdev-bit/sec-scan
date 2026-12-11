import ipaddress
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from app.core.security import (
    DomainResolution,
    SSRFBlockedError,
    resolve_and_validate_host,
)

MAX_STREAM_BYTES = 1_572_864  # 1.5 MB strict download cutoff
USER_AGENT = "SEC-SCAN/2.0 (+https://sec-scan.codewhix.lol)"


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
    truncated: bool = False


def _format_ip_host(ip_str: str) -> str:
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address):
        return f"[{ip_str}]"
    return ip_str


def _build_pinned_request_args(
    logical_url: str,
    resolution: DomainResolution,
) -> tuple[str, dict[str, str], dict[str, str]]:
    """
    Pin an HTTP/HTTPS URL to the pre-validated IP address to prevent DNS rebinding TOCTOU,
    while preserving the Host header and TLS SNI hostname.
    """
    parsed = httpx.URL(logical_url)
    original_host = parsed.host
    pinned_ip = resolution.all_ips[0]
    pinned_host = _format_ip_host(pinned_ip)

    port_suffix = f":{parsed.port}" if parsed.port else ""
    host_header = f"{original_host}{port_suffix}"

    raw_path = parsed.raw_path.decode("ascii", errors="replace") if parsed.raw_path else "/"
    pinned_url = f"{parsed.scheme}://{pinned_host}{port_suffix}{raw_path}"

    headers = {"Host": host_header}
    extensions = {"sni_hostname": original_host} if parsed.scheme == "https" else {}
    return pinned_url, headers, extensions


async def safe_fetch(
    url: str,
    client: httpx.AsyncClient,
    *,
    max_redirects: int = 6,
    read_body: bool = True,
    max_body_bytes: int = MAX_STREAM_BYTES,
    initial_resolution: DomainResolution | None = None,
    extra_headers: dict[str, str] | None = None,
) -> SafeHttpResponse:
    """
    Perform a DNS-pinned streaming HTTP GET request with SSRF validation on every hop
    and a strict byte cutoff (default 1.5 MB) to prevent memory exhaustion.
    """
    current_url = url
    redirect_chain: list[dict] = []
    start = time.perf_counter()
    cap = min(max_body_bytes, MAX_STREAM_BYTES)

    for hop in range(max_redirects + 1):
        parsed = httpx.URL(current_url)
        if parsed.scheme not in ("http", "https") or not parsed.host:
            raise SSRFBlockedError(f"Unsupported or invalid redirect target: {current_url}")

        if hop == 0 and initial_resolution is not None and initial_resolution.domain == parsed.host:
            resolution = initial_resolution
        else:
            resolution = await resolve_and_validate_host(parsed.host)

        pinned_url, pin_headers, extensions = _build_pinned_request_args(
            current_url, resolution
        )
        req_headers = {**(extra_headers or {}), **pin_headers}
        hop_start = time.perf_counter()

        async with client.stream(
            "GET",
            pinned_url,
            headers=req_headers,
            extensions=extensions,
            follow_redirects=False,
        ) as response:
            if response.is_redirect and "location" in response.headers:
                location = response.headers["location"].strip()
                next_url = urljoin(current_url, location)
                redirect_chain.append({
                    "from": current_url,
                    "to": next_url,
                    "status_code": response.status_code,
                    "latency_ms": int((time.perf_counter() - hop_start) * 1000),
                })
                current_url = next_url
                continue

            chunks: list[bytes] = []
            total_bytes = 0
            truncated = False

            if read_body:
                async for chunk in response.aiter_bytes():
                    if not chunk:
                        continue
                    remaining = cap - total_bytes
                    if len(chunk) > remaining:
                        if remaining > 0:
                            chunks.append(chunk[:remaining])
                            total_bytes += remaining
                        truncated = True
                        break
                    chunks.append(chunk)
                    total_bytes += len(chunk)
                    if total_bytes >= cap:
                        truncated = True
                        break

            elapsed_ms = int((time.perf_counter() - start) * 1000)
            content_type = response.headers.get("content-type", "")
            set_cookies = response.headers.get_list("set-cookie")

            body_text = ""
            if read_body and chunks:
                encoding = response.encoding or "utf-8"
                body_text = b"".join(chunks).decode(encoding, errors="replace")

            return SafeHttpResponse(
                url=current_url,
                status_code=response.status_code,
                headers=response.headers,
                set_cookies=set_cookies,
                body_text=body_text,
                content_type=content_type,
                redirect_chain=redirect_chain,
                elapsed_ms=elapsed_ms,
                truncated=truncated,
            )

    raise httpx.TooManyRedirects(f"Exceeded {max_redirects} redirects starting at {url}")


async def trace_http_redirect(
    domain: str,
    client: httpx.AsyncClient,
    *,
    max_hops: int = 5,
    initial_resolution: DomainResolution | None = None,
) -> dict:
    """
    Probe http://{domain} using DNS-pinned hops and trace up to `max_hops` redirects
    to verify HTTP-to-HTTPS upgrading and permanent status codes.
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

            if hop == 0 and initial_resolution is not None and initial_resolution.domain == parsed.host:
                resolution = initial_resolution
            else:
                resolution = await resolve_and_validate_host(parsed.host)

            pinned_url, pin_headers, extensions = _build_pinned_request_args(
                current_url, resolution
            )
            hop_start = time.perf_counter()

            async with client.stream(
                "GET",
                pinned_url,
                headers=pin_headers,
                extensions=extensions,
                follow_redirects=False,
            ) as response:
                hop_ms = int((time.perf_counter() - hop_start) * 1000)
                if hop == 0:
                    info["http_available"] = True
                    info["http_status_code"] = response.status_code

                if response.is_redirect and "location" in response.headers:
                    next_url = urljoin(current_url, response.headers["location"].strip())
                    info["redirect_chain"].append({
                        "from": current_url,
                        "to": next_url,
                        "status_code": response.status_code,
                        "latency_ms": hop_ms,
                    })
                    if next_url.lower().startswith("https://"):
                        info["http_redirects_to_https"] = True
                        info["permanent_redirect"] = response.status_code in (301, 308)
                        info["http_final_url"] = next_url
                        break
                    current_url = next_url
                    continue

                info["http_final_url"] = current_url
                break

    except (SSRFBlockedError, ValueError) as exc:
        info["error"] = str(exc)
    except httpx.RequestError as exc:
        info["error"] = str(exc)

    return info
