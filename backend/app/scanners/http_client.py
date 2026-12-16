import ipaddress
import time
from dataclasses import dataclass, field
from urllib.parse import urljoin

import httpx

from app.core.security import (
    DomainResolution,
    SSRFBlockedError,
    is_public_ip,
    resolve_and_validate_host,
)

MAX_STREAM_BYTES = 1_572_864  # 1.5 MB strict download cutoff
USER_AGENT = "SEC-SCAN/4.0 (+https://sec-scan.codewhix.lol)"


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


class PinnedAsyncHTTPTransport(httpx.AsyncBaseTransport):
    """
    Custom httpx.AsyncBaseTransport that prevents DNS-rebinding TOCTOU attacks by:
    1. Resolving & validating the target host once per hop (or reusing a pre-validated DomainResolution).
    2. Pinning the underlying socket connection directly to the validated public IP.
    3. Preserving the original hostname in the Host header and TLS sni_hostname extension.
    """

    def __init__(
        self,
        *,
        inner: httpx.AsyncBaseTransport | None = None,
        resolution_cache: dict[str, DomainResolution] | None = None,
        **kwargs,
    ) -> None:
        self._inner = inner or httpx.AsyncHTTPTransport(**kwargs)
        self._resolution_cache: dict[str, DomainResolution] = (
            resolution_cache if resolution_cache is not None else {}
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        if url.scheme not in ("http", "https") or not url.host:
            raise SSRFBlockedError(f"Unsupported or invalid target URL: {url}")

        host = url.host.lower()
        # Allow explicit pre-resolved DomainResolution via extension or cache
        resolution: DomainResolution | None = request.extensions.get("pinned_resolution")
        if resolution is None or resolution.domain != host:
            resolution = self._resolution_cache.get(host)
        if resolution is None:
            # If host is already an IP literal, verify it's public; else resolve via DNS
            try:
                ipaddress.ip_address(host.strip("[]"))
                if not is_public_ip(host.strip("[]")):
                    raise SSRFBlockedError(f"Blocked non-public IP: {host}")
                pinned_ip = host.strip("[]")
                pinned_url_str = str(url)
                pinned_headers = dict(request.headers)
                pinned_ext = dict(request.extensions)
            except ValueError:
                resolution = await resolve_and_validate_host(host)
                self._resolution_cache[host] = resolution
                pinned_url_str, pin_hdrs, pin_ext = _build_pinned_request_args(
                    str(url), resolution
                )
                merged_headers = httpx.Headers(request.headers)
                for k, v in pin_hdrs.items():
                    merged_headers[k] = v
                pinned_headers = merged_headers
                pinned_ext = {**dict(request.extensions), **pin_ext}
        else:
            pinned_url_str, pin_hdrs, pin_ext = _build_pinned_request_args(
                str(url), resolution
            )
            merged_headers = httpx.Headers(request.headers)
            for k, v in pin_hdrs.items():
                merged_headers[k] = v
            pinned_headers = merged_headers
            pinned_ext = {**dict(request.extensions), **pin_ext}

        pinned_ext.pop("pinned_resolution", None)
        pinned_request = httpx.Request(
            method=request.method,
            url=pinned_url_str,
            headers=pinned_headers,
            stream=request.stream,
            extensions=pinned_ext,
        )
        return await self._inner.handle_async_request(pinned_request)

    async def aclose(self) -> None:
        await self._inner.aclose()


def create_pinned_async_client(
    *,
    timeout: httpx.Timeout | float = 10.0,
    headers: dict[str, str] | None = None,
    initial_resolution: DomainResolution | None = None,
) -> httpx.AsyncClient:
    res_cache = {}
    if initial_resolution is not None:
        res_cache[initial_resolution.domain] = initial_resolution
    transport = PinnedAsyncHTTPTransport(resolution_cache=res_cache)
    return httpx.AsyncClient(
        transport=transport,
        timeout=timeout,
        headers=headers,
    )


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
    uses_pinned_transport = isinstance(
        getattr(client, "_transport", None), PinnedAsyncHTTPTransport
    )

    for hop in range(max_redirects + 1):
        parsed = httpx.URL(current_url)
        if parsed.scheme not in ("http", "https") or not parsed.host:
            raise SSRFBlockedError(f"Unsupported or invalid redirect target: {current_url}")

        if hop == 0 and initial_resolution is not None and initial_resolution.domain == parsed.host:
            resolution = initial_resolution
        else:
            resolution = await resolve_and_validate_host(parsed.host)

        if uses_pinned_transport:
            target_url = current_url
            req_headers = dict(extra_headers or {})
            extensions = {"pinned_resolution": resolution}
        else:
            pinned_url, pin_headers, extensions = _build_pinned_request_args(
                current_url, resolution
            )
            target_url = pinned_url
            req_headers = {**(extra_headers or {}), **pin_headers}

        hop_start = time.perf_counter()

        async with client.stream(
            "GET",
            target_url,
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
    uses_pinned_transport = isinstance(
        getattr(client, "_transport", None), PinnedAsyncHTTPTransport
    )

    try:
        for hop in range(max_hops + 1):
            parsed = httpx.URL(current_url)
            if parsed.scheme not in ("http", "https") or not parsed.host:
                break

            if hop == 0 and initial_resolution is not None and initial_resolution.domain == parsed.host:
                resolution = initial_resolution
            else:
                resolution = await resolve_and_validate_host(parsed.host)

            if uses_pinned_transport:
                target_url = current_url
                req_headers = {}
                extensions = {"pinned_resolution": resolution}
            else:
                pinned_url, pin_headers, extensions = _build_pinned_request_args(
                    current_url, resolution
                )
                target_url = pinned_url
                req_headers = pin_headers

            hop_start = time.perf_counter()

            async with client.stream(
                "GET",
                target_url,
                headers=req_headers,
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
