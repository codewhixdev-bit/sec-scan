import asyncio
import time
from datetime import datetime, timezone
from typing import Awaitable, Callable

import httpx

from app.core.security import SSRFBlockedError, resolve_and_validate_host
from app.findings.content import interpret_content
from app.findings.dns import (
    interpret_dkim,
    interpret_dmarc,
    interpret_email_transport,
    interpret_spf,
)
from app.findings.dns_security import (
    interpret_caa,
    interpret_ct_logs,
    interpret_dnssec,
    interpret_subdomain_takeover,
)
from app.findings.exposure import interpret_exposure
from app.findings.headers import interpret_headers
from app.findings.https import interpret_https
from app.findings.tls import interpret_tls
from app.scanners.content import check_html_content
from app.scanners.dns import (
    check_dkim,
    check_dmarc,
    check_email_transport_security,
    check_mx,
    check_spf,
)
from app.scanners.dns_security import (
    check_caa,
    check_dnssec,
    check_subdomain_takeover,
)
from app.scanners.domain_intel import check_ct_logs, check_domain_intel
from app.scanners.exposure import check_exposure
from app.scanners.headers import check_headers
from app.scanners.http_client import USER_AGENT, safe_fetch, trace_http_redirect
from app.scanners.https import check_https
from app.scanners.tls import check_tls
from app.scoring.score import calculate_score

ProgressCallback = Callable[[str, str, str], Awaitable[None]]

SCAN_PIPELINE_STEPS = [
    ("dns_ssrf", "RESOLVING TARGET & VERIFYING NETWORK BOUNDARY"),
    ("transport", "CHECKING HTTPS REDIRECTS & TLS CERTIFICATE"),
    ("headers", "ANALYZING HEADERS, CORS, COOKIES & FINGERPRINT"),
    ("content", "INSPECTING HTML MIXED CONTENT, SRI & TECH STACK"),
    ("exposure", "PROBING SECURITY.TXT, WELL-KNOWN & DOTFILES"),
    ("email", "VERIFYING MX, SPF, DMARC, DKIM & MTA-STS"),
    ("dns_sec", "INSPECTING DNSSEC, CAA, TAKEOVER & CT LOGS"),
]


async def _emit(cb: ProgressCallback | None, step_id: str, status: str) -> None:
    if cb is None:
        return
    label = dict(SCAN_PIPELINE_STEPS).get(step_id, step_id.upper())
    await cb(step_id, label, status)


async def run_scan(
    domain: str,
    on_progress: ProgressCallback | None = None,
) -> dict:
    """
    Run all passive SEC//SCAN checks concurrently with SSRF protection
    and return a normalized scan report.
    """
    started = time.perf_counter()

    await _emit(on_progress, "dns_ssrf", "active")
    resolution = await resolve_and_validate_host(domain)
    await _emit(on_progress, "dns_ssrf", "completed")

    timeout = httpx.Timeout(10.0, connect=6.0)
    headers = {"User-Agent": USER_AGENT}
    pinned_ip = resolution.all_ips[0] if resolution.all_ips else None

    async with httpx.AsyncClient(timeout=timeout, headers=headers) as client:
        # Step 1: Shared HTTPS fetch (with untrusted Origin for CORS audit) + HTTP trace + TLS
        await _emit(on_progress, "transport", "active")

        async def _safe_https_main():
            try:
                return await safe_fetch(
                    f"https://{domain}",
                    client,
                    initial_resolution=resolution,
                    extra_headers={"Origin": "https://untrusted-origin.example"},
                )
            except (httpx.RequestError, SSRFBlockedError, ValueError):
                return None

        https_response, http_trace, tls_result = await asyncio.gather(
            _safe_https_main(),
            trace_http_redirect(domain, client, initial_resolution=resolution),
            check_tls(domain, resolved_ip=pinned_ip),
        )
        https_result = await check_https(
            domain,
            client=client,
            https_response=https_response,
            http_trace=http_trace,
        )
        await _emit(on_progress, "transport", "completed")

        # Step 2: Run headers, content, exposure, email (incl. DKIM), and DNS/takeover/CT logs concurrently
        await _emit(on_progress, "headers", "active")
        await _emit(on_progress, "content", "active")
        await _emit(on_progress, "exposure", "active")
        await _emit(on_progress, "email", "active")
        await _emit(on_progress, "dns_sec", "active")

        async def _run_headers():
            res = await check_headers(
                domain, client=client, https_response=https_response
            )
            await _emit(on_progress, "headers", "completed")
            return res

        async def _run_content():
            res = check_html_content(domain, https_response)
            await _emit(on_progress, "content", "completed")
            return res

        async def _run_exposure():
            res = await check_exposure(
                domain, client=client, initial_resolution=resolution
            )
            await _emit(on_progress, "exposure", "completed")
            return res

        async def _run_email():
            mx_res, spf_res, dmarc_res, dkim_res, et_res = await asyncio.gather(
                check_mx(domain),
                check_spf(domain),
                check_dmarc(domain),
                check_dkim(domain),
                check_email_transport_security(domain),
            )
            await _emit(on_progress, "email", "completed")
            return mx_res, spf_res, dmarc_res, dkim_res, et_res

        async def _run_dns_sec():
            dnssec_res, caa_res, takeover_res, ct_res, intel_res = await asyncio.gather(
                check_dnssec(domain),
                check_caa(domain),
                check_subdomain_takeover(domain, client=client),
                check_ct_logs(domain, client=client),
                check_domain_intel(domain, resolution=resolution, client=client),
            )
            await _emit(on_progress, "dns_sec", "completed")
            return dnssec_res, caa_res, takeover_res, ct_res, intel_res

        (
            headers_result,
            content_result,
            exposure_result,
            (mx_result, spf_result, dmarc_result, dkim_result, email_transport_result),
            (dnssec_result, caa_result, takeover_result, ct_result, intel_result),
        ) = await asyncio.gather(
            _run_headers(),
            _run_content(),
            _run_exposure(),
            _run_email(),
            _run_dns_sec(),
        )

    # Interpret all findings
    https_finding = interpret_https(https_result)
    tls_finding = interpret_tls(tls_result)
    headers_findings = interpret_headers(headers_result)
    content_findings = interpret_content(content_result)
    exposure_findings = interpret_exposure(exposure_result)
    spf_finding = interpret_spf(spf_result, mx_result=mx_result)
    dmarc_finding = interpret_dmarc(dmarc_result)
    dkim_finding = interpret_dkim(dkim_result, mx_result=mx_result)
    email_transport_finding = interpret_email_transport(email_transport_result)
    dnssec_finding = interpret_dnssec(dnssec_result)
    caa_finding = interpret_caa(caa_result)
    takeover_finding = interpret_subdomain_takeover(takeover_result)
    ct_finding = interpret_ct_logs(ct_result)

    checks = {
        "https": {"result": https_result, "finding": https_finding},
        "tls": {"result": tls_result, "finding": tls_finding},
        "headers": {"result": headers_result, "findings": headers_findings},
        "content": {"result": content_result, "findings": content_findings},
        "exposure": {"result": exposure_result, "findings": exposure_findings},
        "mx": {"result": mx_result},
        "spf": {"result": spf_result, "finding": spf_finding},
        "dmarc": {"result": dmarc_result, "finding": dmarc_finding},
        "dkim": {"result": dkim_result, "finding": dkim_finding},
        "email_transport": {
            "result": email_transport_result,
            "finding": email_transport_finding,
        },
        "dnssec": {"result": dnssec_result, "finding": dnssec_finding},
        "caa": {"result": caa_result, "finding": caa_finding},
        "subdomain_takeover": {
            "result": takeover_result,
            "finding": takeover_finding,
        },
        "ct_logs": {"result": ct_result, "finding": ct_finding},
        "domain_intel": {"result": intel_result},
    }

    scoring = calculate_score(checks)
    duration_ms = int((time.perf_counter() - started) * 1000)

    return {
        "domain": domain,
        "status": "completed",
        "score": scoring["score"],
        "summary": scoring["summary"],
        "categories": scoring["categories"],
        "findings": scoring["findings"],
        "checks": checks,
        "meta": {
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "duration_ms": duration_ms,
            "cached": False,
            "ipv4": resolution.ipv4,
            "ipv6": resolution.ipv6,
            "nameservers": intel_result.get("nameservers", []),
            "cdn_waf": headers_result.get("cdn_waf", []),
            "tls_version": tls_result.get("tls_version"),
            "registrar": intel_result.get("registrar"),
            "domain_days_until_expiry": intel_result.get("days_until_expiry"),
            "frameworks": content_result.get("frameworks", []),
        },
    }
