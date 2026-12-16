def interpret_https(result: dict) -> dict:
    """Convert raw HTTPS scanner results into an actionable finding."""
    waf_detected = bool(result.get("waf_challenge_detected"))
    waf_provider = result.get("waf_provider")
    evidence = {
        "https_available": result.get("https_available"),
        "https_status_code": result.get("https_status_code"),
        "https_final_url": result.get("https_final_url"),
        "http_available": result.get("http_available"),
        "http_redirects_to_https": result.get("http_redirects_to_https"),
        "permanent_redirect": result.get("permanent_redirect"),
        "redirect_chain": result.get("redirect_chain", []),
        "response_time_ms": result.get("response_time_ms"),
        "waf_challenge_detected": waf_detected,
        "waf_provider": waf_provider,
        "waf_signal": result.get("waf_signal"),
    }

    if not result.get("https_available"):
        return {
            "id": "https",
            "category": "transport",
            "title": "HTTPS is not available",
            "severity": "critical",
            "summary": "Your website could not be reached using HTTPS.",
            "why_it_matters": (
                "Without HTTPS, traffic between visitors and your website is unencrypted "
                "and vulnerable to interception or tampering."
            ),
            "recommendation": (
                "Enable HTTPS on your web server or CDN and install a valid TLS certificate."
            ),
            "current_value": "HTTPS UNREACHABLE",
            "recommended_value": "HTTPS 200 OK + HTTP 301/308 redirect to https://",
            "fix_snippet": {
                "language": "nginx",
                "label": "NGINX HTTPS REDIRECT",
                "code": "server {\n  listen 80;\n  return 301 https://$host$request_uri;\n}",
            },
            "evidence": evidence,
        }

    waf_note = (
        f" Edge WAF ({waf_provider} HTTP {result.get('https_status_code')}) returned a bot-challenge interstitial."
        if waf_detected
        else ""
    )

    if result.get("http_available") and not result.get("http_redirects_to_https"):
        return {
            "id": "https",
            "category": "transport",
            "title": "HTTP does not redirect to HTTPS",
            "severity": "warning",
            "summary": (
                "Your website supports HTTPS, but plain HTTP requests are not "
                "redirected to the secure version." + waf_note
            ),
            "why_it_matters": (
                "Visitors or links using http:// may communicate without encryption "
                "or expose session tokens on first connection."
            ),
            "recommendation": (
                "Configure a permanent (301 or 308) redirect from HTTP to HTTPS."
            ),
            "current_value": f"HTTP {result.get('http_status_code') or '200'} (no HTTPS redirect)",
            "recommended_value": "HTTP 301/308 -> https://",
            "fix_snippet": {
                "language": "nginx",
                "label": "NGINX PERMANENT REDIRECT",
                "code": "server {\n  listen 80;\n  server_name _;\n  return 301 https://$host$request_uri;\n}",
            },
            "evidence": evidence,
        }

    if result.get("http_redirects_to_https") and not result.get("permanent_redirect"):
        return {
            "id": "https",
            "category": "transport",
            "title": "HTTPS redirect uses temporary status code",
            "severity": "warning",
            "summary": (
                "HTTP traffic redirects to HTTPS, but uses a temporary redirect "
                "instead of a permanent 301 or 308 status." + waf_note
            ),
            "why_it_matters": (
                "Temporary redirects prevent browsers and search engines from caching "
                "the HTTPS upgrade across visits."
            ),
            "recommendation": (
                "Switch your HTTP-to-HTTPS redirect from 302/307 to 301 or 308."
            ),
            "current_value": f"HTTP {result.get('http_status_code') or '302'} temporary redirect",
            "recommended_value": "HTTP 301/308 permanent redirect to https://",
            "fix_snippet": {
                "language": "nginx",
                "label": "NGINX 301 REDIRECT",
                "code": "return 301 https://$host$request_uri;",
            },
            "evidence": evidence,
        }

    return {
        "id": "https",
        "category": "transport",
        "title": (
            f"HTTPS is enabled ({waf_provider} bot-challenge intercepted probe)"
            if waf_detected
            else "HTTPS is configured correctly"
        ),
        "severity": "info",
        "summary": (
            "Your website is reachable over HTTPS and HTTP traffic permanently "
            "redirects to HTTPS." + waf_note
        ),
        "why_it_matters": (
            "HTTPS encrypts all data exchanged between visitors and your website."
        ),
        "recommendation": (
            "Keep HTTPS enforced and ensure all subdomains also redirect HTTP to HTTPS."
        ),
        "current_value": f"HTTPS {result.get('https_status_code') or 200} (HTTP 301/308 -> HTTPS)",
        "recommended_value": "HTTPS 200 OK + HTTP 301/308 redirect to https://",
        "evidence": evidence,
    }


def interpret_http3(result: dict) -> dict:
    """Convert Alt-Svc HTTP/3 & QUIC discovery into an informational transport finding."""
    h3_supported = bool(result.get("http3_supported"))
    telemetry = {
        "http3_supported": h3_supported,
        "alt_svc": result.get("alt_svc"),
        "h3_endpoints": result.get("h3_endpoints", []),
    }

    if h3_supported:
        return {
            "id": "http3",
            "category": "transport",
            "title": "HTTP/3 (QUIC) advertised via Alt-Svc",
            "severity": "info",
            "status": "SECURE",
            "summary": (
                f"Server advertises HTTP/3 endpoints ({', '.join(telemetry['h3_endpoints'])})."
            ),
            "why_it_matters": "HTTP/3 over QUIC provides built-in TLS 1.3 transport encryption and faster connection establishment.",
            "recommendation": "Keep Alt-Svc HTTP/3 enabled alongside HTTP/2 fallback.",
            "remediation": "Keep Alt-Svc HTTP/3 enabled alongside HTTP/2 fallback.",
            "current_value": result.get("alt_svc") or ", ".join(telemetry["h3_endpoints"]),
            "recommended_value": 'Alt-Svc: h3=":443"; ma=86400',
            "evidence": telemetry,
            "raw_telemetry": telemetry,
        }

    return {
        "id": "http3",
        "category": "transport",
        "title": "HTTP/3 (QUIC) not advertised in Alt-Svc",
        "severity": "info",
        "status": "INFO",
        "summary": "No Alt-Svc h3 advertisement was detected on the HTTPS response.",
        "why_it_matters": "HTTP/3 reduces TLS handshake latency and improves resilience on lossy mobile networks.",
        "recommendation": "Enable HTTP/3 / QUIC at your CDN or web server if supported.",
        "remediation": "Enable HTTP/3 / QUIC at your CDN or web server if supported.",
        "current_value": result.get("alt_svc") or "MISSING",
        "recommended_value": 'Alt-Svc: h3=":443"; ma=86400',
        "evidence": telemetry,
        "raw_telemetry": telemetry,
    }
