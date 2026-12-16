import asyncio
import time
from datetime import datetime, timezone
from typing import Awaitable, Callable

import httpx

from app.core.security import SSRFBlockedError, resolve_and_validate_host
from app.findings.content import interpret_content, interpret_js_secrets
from app.findings.dns import (
    interpret_dkim,
    interpret_dmarc,
    interpret_email_transport,
    interpret_spf,
    interpret_spoofing_matrix,
)
from app.findings.dns_security import (
    interpret_asn_info,
    interpret_caa,
    interpret_ct_logs,
    interpret_dnssec,
    interpret_ns_redundancy,
    interpret_subdomain_takeover,
)
from app.findings.exposure import interpret_exposure
from app.findings.headers import interpret_headers
from app.findings.https import interpret_http3, interpret_https
from app.findings.supply_chain import interpret_supply_chain
from app.findings.tls import interpret_tls
from app.scanners.content import check_html_content, check_js_secrets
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
    check_ns_redundancy,
    check_subdomain_takeover,
)
from app.scanners.domain_intel import check_asn_info, check_ct_logs, check_domain_intel
from app.scanners.exposure import check_exposure
from app.scanners.headers import check_headers
from app.scanners.http_client import (
    USER_AGENT,
    create_pinned_async_client,
    safe_fetch,
    trace_http_redirect,
)
from app.scanners.https import check_https
from app.scanners.supply_chain import check_supply_chain
from app.scanners.tls import check_tls
from app.scoring.attack_chains import correlate_attack_chains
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

    async with create_pinned_async_client(
        timeout=timeout,
        headers=headers,
        initial_resolution=resolution,
    ) as client:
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
            content_res = check_html_content(domain, https_response)
            js_sec_res, supply_res = await asyncio.gather(
                check_js_secrets(
                    domain,
                    https_response,
                    content_res.get("all_script_urls", []),
                    client=client,
                    initial_resolution=resolution,
                ),
                check_supply_chain(domain, https_response),
            )
            await _emit(on_progress, "content", "completed")
            return content_res, js_sec_res, supply_res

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
            (
                dnssec_res,
                caa_res,
                ns_res,
                takeover_res,
                ct_res,
                asn_res,
                intel_res,
            ) = await asyncio.gather(
                check_dnssec(domain),
                check_caa(domain),
                check_ns_redundancy(domain),
                check_subdomain_takeover(domain, client=client),
                check_ct_logs(domain, client=client),
                check_asn_info(resolution),
                check_domain_intel(domain, resolution=resolution, client=client),
            )
            await _emit(on_progress, "dns_sec", "completed")
            return dnssec_res, caa_res, ns_res, takeover_res, ct_res, asn_res, intel_res

        (
            headers_result,
            (content_result, js_secrets_result, supply_chain_result),
            exposure_result,
            (mx_result, spf_result, dmarc_result, dkim_result, email_transport_result),
            (
                dnssec_result,
                caa_result,
                ns_redundancy_result,
                takeover_result,
                ct_result,
                asn_result,
                intel_result,
            ),
        ) = await asyncio.gather(
            _run_headers(),
            _run_content(),
            _run_exposure(),
            _run_email(),
            _run_dns_sec(),
        )

    # Interpret all findings
    https_finding = interpret_https(https_result)
    http3_finding = interpret_http3(https_result)
    tls_finding = interpret_tls(tls_result)
    headers_findings = interpret_headers(headers_result)
    content_findings = interpret_content(content_result)
    js_secrets_finding = interpret_js_secrets(js_secrets_result)
    supply_chain_finding = interpret_supply_chain(supply_chain_result)
    exposure_findings = interpret_exposure(exposure_result)
    spf_finding = interpret_spf(spf_result, mx_result=mx_result)
    dmarc_finding = interpret_dmarc(dmarc_result)
    dkim_finding = interpret_dkim(dkim_result, mx_result=mx_result)
    spoofing_matrix_finding = interpret_spoofing_matrix(
        mx_result, spf_result, dkim_result, dmarc_result
    )
    email_transport_finding = interpret_email_transport(email_transport_result)
    dnssec_finding = interpret_dnssec(dnssec_result)
    caa_finding = interpret_caa(caa_result)
    ns_redundancy_finding = interpret_ns_redundancy(ns_redundancy_result)
    takeover_finding = interpret_subdomain_takeover(takeover_result)
    ct_finding = interpret_ct_logs(ct_result)
    asn_finding = interpret_asn_info(asn_result)

    checks = {
        "https": {"result": https_result, "finding": https_finding},
        "http3": {
            "result": {
                "http3_supported": https_result.get("http3_supported", False),
                "alt_svc": https_result.get("alt_svc"),
                "h3_endpoints": https_result.get("h3_endpoints", []),
            },
            "finding": http3_finding,
        },
        "tls": {"result": tls_result, "finding": tls_finding},
        "headers": {"result": headers_result, "findings": headers_findings},
        "content": {"result": content_result, "findings": content_findings},
        "js_secrets": {"result": js_secrets_result, "finding": js_secrets_finding},
        "supply_chain": {"result": supply_chain_result, "finding": supply_chain_finding},
        "exposure": {"result": exposure_result, "findings": exposure_findings},
        "mx": {"result": mx_result},
        "spf": {"result": spf_result, "finding": spf_finding},
        "dmarc": {"result": dmarc_result, "finding": dmarc_finding},
        "dkim": {"result": dkim_result, "finding": dkim_finding},
        "email_spoofing_matrix": {
            "result": spoofing_matrix_finding["raw_telemetry"]["spoofing_matrix"],
            "finding": spoofing_matrix_finding,
        },
        "email_transport": {
            "result": email_transport_result,
            "finding": email_transport_finding,
        },
        "dnssec": {"result": dnssec_result, "finding": dnssec_finding},
        "caa": {"result": caa_result, "finding": caa_finding},
        "ns_redundancy": {
            "result": ns_redundancy_result,
            "finding": ns_redundancy_finding,
        },
        "subdomain_takeover": {
            "result": takeover_result,
            "finding": takeover_finding,
        },
        "ct_logs": {"result": ct_result, "finding": ct_finding},
        "asn_intel": {"result": asn_result, "finding": asn_finding},
        "domain_intel": {"result": intel_result},
    }

    scoring = calculate_score(checks)
    attack_chains = correlate_attack_chains(scoring["findings"], checks)
    duration_ms = int((time.perf_counter() - started) * 1000)

    return {
        "domain": domain,
        "status": "completed",
        "score": scoring["score"],
        "summary": scoring["summary"],
        "categories": scoring["categories"],
        "compliance_summary": scoring["compliance_summary"],
        "attack_chains": attack_chains,
        "supply_chain": supply_chain_result,
        "findings": scoring["findings"],
        "checks": checks,
        "meta": {
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "duration_ms": duration_ms,
            "cached": False,
            "ipv4": resolution.ipv4,
            "ipv6": resolution.ipv6,
            "nameservers": intel_result.get("nameservers")
            or ns_redundancy_result.get("nameservers", []),
            "cdn_waf": headers_result.get("cdn_waf", []),
            "waf_challenge_detected": bool(
                headers_result.get("waf_challenge_detected")
                or https_result.get("waf_challenge_detected")
            ),
            "waf_provider": (headers_result.get("waf_challenge") or {}).get(
                "waf_provider"
            )
            or https_result.get("waf_provider"),
            "tls_version": tls_result.get("tls_version"),
            "pqc_ready": bool(tls_result.get("pqc_ready")),
            "pqc_group": tls_result.get("pqc_group"),
            "http3_supported": https_result.get("http3_supported", False),
            "registrar": intel_result.get("registrar"),
            "domain_days_until_expiry": intel_result.get("days_until_expiry"),
            "frameworks": content_result.get("frameworks", []),
            "asn": asn_result.get("asn"),
            "asn_org": asn_result.get("org_name"),
            "spoofing_matrix": spoofing_matrix_finding["raw_telemetry"]["spoofing_matrix"],
        },
    }
