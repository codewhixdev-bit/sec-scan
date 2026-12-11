def interpret_https(result: dict) -> dict:
    """Convert raw HTTPS scanner results into an actionable finding."""
    evidence = {
        "https_available": result.get("https_available"),
        "https_status_code": result.get("https_status_code"),
        "https_final_url": result.get("https_final_url"),
        "http_available": result.get("http_available"),
        "http_redirects_to_https": result.get("http_redirects_to_https"),
        "permanent_redirect": result.get("permanent_redirect"),
        "redirect_chain": result.get("redirect_chain", []),
        "response_time_ms": result.get("response_time_ms"),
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
            "fix_snippet": {
                "language": "nginx",
                "label": "NGINX HTTPS REDIRECT",
                "code": "server {\n  listen 80;\n  return 301 https://$host$request_uri;\n}",
            },
            "evidence": evidence,
        }

    if result.get("http_available") and not result.get("http_redirects_to_https"):
        return {
            "id": "https",
            "category": "transport",
            "title": "HTTP does not redirect to HTTPS",
            "severity": "warning",
            "summary": (
                "Your website supports HTTPS, but plain HTTP requests are not "
                "redirected to the secure version."
            ),
            "why_it_matters": (
                "Visitors or links using http:// may communicate without encryption "
                "or expose session tokens on first connection."
            ),
            "recommendation": (
                "Configure a permanent (301 or 308) redirect from HTTP to HTTPS."
            ),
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
                "instead of a permanent 301 or 308 status."
            ),
            "why_it_matters": (
                "Temporary redirects prevent browsers and search engines from caching "
                "the HTTPS upgrade across visits."
            ),
            "recommendation": (
                "Switch your HTTP-to-HTTPS redirect from 302/307 to 301 or 308."
            ),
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
        "title": "HTTPS is configured correctly",
        "severity": "info",
        "summary": (
            "Your website is reachable over HTTPS and HTTP traffic permanently "
            "redirects to HTTPS."
        ),
        "why_it_matters": (
            "HTTPS encrypts all data exchanged between visitors and your website."
        ),
        "recommendation": (
            "Keep HTTPS enforced and ensure all subdomains also redirect HTTP to HTTPS."
        ),
        "evidence": evidence,
    }
