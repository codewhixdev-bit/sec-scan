WEAK_REFERRER_POLICIES = {"unsafe-url", "no-referrer-when-downgrade", "origin"}


def interpret_headers(result: dict) -> list[dict]:
    """Convert raw HTTP header, cookie, and disclosure results into findings."""
    findings: list[dict] = []

    if not result.get("available"):
        findings.append({
            "id": "headers_unavailable",
            "category": "browser_defense",
            "title": "Security headers could not be checked",
            "severity": "warning",
            "summary": "We could not retrieve the website's HTTP response headers.",
            "why_it_matters": (
                "Without inspecting response headers, browser defenses cannot be verified."
            ),
            "recommendation": "Ensure the domain is reachable over HTTPS and re-run the scan.",
            "evidence": {"error": result.get("error")},
        })
        return findings

    headers = result.get("headers", {})
    parsed = result.get("parsed", {})

    # 1. HSTS (value-aware)
    hsts = headers.get("strict-transport-security", {})
    hsts_parsed = parsed.get("hsts", {})
    if not hsts.get("present"):
        findings.append({
            "id": "hsts",
            "category": "browser_defense",
            "title": "HSTS is missing",
            "severity": "warning",
            "summary": "Your website does not send a Strict-Transport-Security header.",
            "why_it_matters": (
                "HSTS instructs browsers to always connect via HTTPS, preventing SSL-stripping attacks."
            ),
            "recommendation": "Add Strict-Transport-Security with at least a 1-year max-age.",
            "fix_snippet": {
                "language": "http",
                "label": "RECOMMENDED HEADER",
                "code": "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
            },
            "evidence": {"present": False},
        })
    else:
        max_age = hsts_parsed.get("max_age")
        if max_age is None or max_age < 15552000:
            findings.append({
                "id": "hsts",
                "category": "browser_defense",
                "title": "HSTS max-age is too short",
                "severity": "warning",
                "summary": (
                    f"HSTS is present, but max-age ({max_age or 0}s) is below the recommended "
                    "6-to-12 month minimum."
                ),
                "why_it_matters": (
                    "Short HSTS lifetimes expire quickly, leaving returning visitors exposed to downgrade attacks."
                ),
                "recommendation": "Increase max-age to at least 31536000 seconds (1 year).",
                "fix_snippet": {
                    "language": "http",
                    "label": "RECOMMENDED HEADER",
                    "code": "Strict-Transport-Security: max-age=31536000; includeSubDomains",
                },
                "evidence": {"value": hsts.get("value"), **hsts_parsed},
            })
        else:
            findings.append({
                "id": "hsts",
                "category": "browser_defense",
                "title": "HSTS is enabled",
                "severity": "info",
                "summary": (
                    f"Strict-Transport-Security is configured with max-age={max_age}s"
                    + (" and includeSubDomains." if hsts_parsed.get("include_subdomains") else ".")
                ),
                "why_it_matters": "HSTS prevents browsers from downgrading to insecure HTTP.",
                "recommendation": "Keep HSTS enabled and consider adding preload if all subdomains use HTTPS.",
                "evidence": {"value": hsts.get("value"), **hsts_parsed},
            })

    # 2. Content-Security-Policy (value-aware)
    csp = headers.get("content-security-policy", {})
    csp_parsed = parsed.get("csp", {})
    if not csp.get("present"):
        findings.append({
            "id": "csp",
            "category": "browser_defense",
            "title": "Content Security Policy is missing",
            "severity": "warning",
            "summary": "Your website does not send a Content-Security-Policy header.",
            "why_it_matters": (
                "Without CSP, browsers cannot restrict unauthorized scripts, increasing XSS impact."
            ),
            "recommendation": "Deploy a strict CSP starting with default-src 'self' and script nonces/hashes.",
            "fix_snippet": {
                "language": "http",
                "label": "BASELINE CSP HEADER",
                "code": "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'",
            },
            "evidence": {"present": False},
        })
    else:
        weaknesses = []
        if csp_parsed.get("unsafe_inline"):
            weaknesses.append("'unsafe-inline'")
        if csp_parsed.get("unsafe_eval"):
            weaknesses.append("'unsafe-eval'")
        if csp_parsed.get("wildcard_source"):
            weaknesses.append("wildcard '*'")

        if weaknesses:
            findings.append({
                "id": "csp",
                "category": "browser_defense",
                "title": "Content Security Policy allows unsafe directives",
                "severity": "warning",
                "summary": (
                    f"CSP is present, but includes permissive directives ({', '.join(weaknesses)}) "
                    "that weaken XSS protection."
                ),
                "why_it_matters": (
                    "Permitting 'unsafe-inline', 'unsafe-eval', or '*' allows injected scripts "
                    "to execute inside the page origin."
                ),
                "recommendation": "Replace unsafe directives with cryptographic nonces or SHA hashes.",
                "evidence": {"value": csp.get("value"), "weaknesses": weaknesses},
            })
        else:
            findings.append({
                "id": "csp",
                "category": "browser_defense",
                "title": "Content Security Policy is configured",
                "severity": "info",
                "summary": "Your website sends a Content-Security-Policy without obvious unsafe wildcards.",
                "why_it_matters": "CSP mitigates cross-site scripting and unauthorized resource loading.",
                "recommendation": "Keep directives tight as new third-party scripts or APIs are added.",
                "evidence": {"value": csp.get("value"), "directives": csp_parsed.get("directives", [])},
            })

    # 3. X-Content-Type-Options
    xcto = headers.get("x-content-type-options", {})
    xcto_val = (xcto.get("value") or "").strip().lower()
    if not xcto.get("present") or xcto_val != "nosniff":
        findings.append({
            "id": "x_content_type_options",
            "category": "browser_defense",
            "title": "X-Content-Type-Options is missing or misconfigured"
            if xcto.get("present")
            else "X-Content-Type-Options is missing",
            "severity": "warning",
            "summary": (
                f"Expected 'nosniff', got '{xcto.get('value')}'."
                if xcto.get("present")
                else "Your website does not send the X-Content-Type-Options header."
            ),
            "why_it_matters": (
                "Without nosniff, browsers may MIME-sniff non-executable uploads into executable scripts."
            ),
            "recommendation": "Set X-Content-Type-Options: nosniff on all responses.",
            "fix_snippet": {
                "language": "http",
                "label": "RECOMMENDED HEADER",
                "code": "X-Content-Type-Options: nosniff",
            },
            "evidence": {"present": xcto.get("present"), "value": xcto.get("value")},
        })
    else:
        findings.append({
            "id": "x_content_type_options",
            "category": "browser_defense",
            "title": "Content type protection is enabled",
            "severity": "info",
            "summary": "Your website sends X-Content-Type-Options: nosniff.",
            "why_it_matters": "Prevents MIME-type confusion attacks in browsers.",
            "recommendation": "Keep X-Content-Type-Options: nosniff enabled across all routes.",
            "evidence": {"value": xcto.get("value")},
        })

    # 4. Clickjacking protection (X-Frame-Options or CSP frame-ancestors)
    xfo = headers.get("x-frame-options", {})
    has_frame_ancestors = csp_parsed.get("has_frame_ancestors", False)
    if xfo.get("present") or has_frame_ancestors:
        findings.append({
            "id": "clickjacking",
            "category": "browser_defense",
            "title": "Clickjacking protection is configured",
            "severity": "info",
            "summary": (
                "Framing is restricted via "
                + ("CSP frame-ancestors" if has_frame_ancestors else f"X-Frame-Options ({xfo.get('value')})")
                + "."
            ),
            "why_it_matters": "Prevents attackers from embedding your site in hidden iframes to trick clicks.",
            "recommendation": "Maintain frame-ancestors 'self' or 'none' in CSP alongside X-Frame-Options.",
            "evidence": {
                "x_frame_options": xfo.get("value"),
                "csp_frame_ancestors": has_frame_ancestors,
            },
        })
    else:
        findings.append({
            "id": "clickjacking",
            "category": "browser_defense",
            "title": "Clickjacking protection is missing",
            "severity": "warning",
            "summary": "Neither X-Frame-Options nor CSP frame-ancestors was detected.",
            "why_it_matters": (
                "Any third-party site can embed your pages in an iframe, enabling UI redressing / clickjacking."
            ),
            "recommendation": "Add X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors.",
            "fix_snippet": {
                "language": "http",
                "label": "CLICKJACKING HEADERS",
                "code": "X-Frame-Options: SAMEORIGIN\nContent-Security-Policy: frame-ancestors 'self'",
            },
            "evidence": {"x_frame_options": None, "csp_frame_ancestors": False},
        })

    # 5. Referrer-Policy
    ref = headers.get("referrer-policy", {})
    ref_val = (ref.get("value") or "").strip().lower()
    if not ref.get("present"):
        findings.append({
            "id": "referrer_policy",
            "category": "browser_defense",
            "title": "Referrer Policy is missing",
            "severity": "warning",
            "summary": "Your website does not specify a Referrer-Policy header.",
            "why_it_matters": "URLs containing tokens or sensitive paths may leak in Referer headers.",
            "recommendation": "Configure Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
            "fix_snippet": {
                "language": "http",
                "label": "RECOMMENDED HEADER",
                "code": "Referrer-Policy: strict-origin-when-cross-origin",
            },
            "evidence": {"present": False},
        })
    elif ref_val in WEAK_REFERRER_POLICIES:
        findings.append({
            "id": "referrer_policy",
            "category": "browser_defense",
            "title": "Referrer Policy is permissive",
            "severity": "warning",
            "summary": f"Referrer-Policy is set to '{ref.get('value')}', which leaks URL details cross-origin.",
            "why_it_matters": "Full URL paths or query strings may be sent to external third parties.",
            "recommendation": "Tighten Referrer-Policy to strict-origin-when-cross-origin.",
            "fix_snippet": {
                "language": "http",
                "label": "RECOMMENDED HEADER",
                "code": "Referrer-Policy: strict-origin-when-cross-origin",
            },
            "evidence": {"value": ref.get("value")},
        })
    else:
        findings.append({
            "id": "referrer_policy",
            "category": "browser_defense",
            "title": "Referrer Policy is configured",
            "severity": "info",
            "summary": f"Your website enforces Referrer-Policy: {ref.get('value')}.",
            "why_it_matters": "Limits referrer leakage when users navigate to external domains.",
            "recommendation": "Keep Referrer-Policy set to strict-origin-when-cross-origin or stricter.",
            "evidence": {"value": ref.get("value")},
        })

    # 6. Permissions-Policy
    perm = headers.get("permissions-policy", {})
    if perm.get("present"):
        findings.append({
            "id": "permissions_policy",
            "category": "browser_defense",
            "title": "Permissions Policy is configured",
            "severity": "info",
            "summary": "Your website sends a Permissions-Policy header restricting browser APIs.",
            "why_it_matters": "Blocks embedded scripts from silently accessing camera, mic, or geolocation.",
            "recommendation": "Keep unused browser features disabled with () syntax.",
            "evidence": {"value": perm.get("value")},
        })
    else:
        findings.append({
            "id": "permissions_policy",
            "category": "browser_defense",
            "title": "Permissions Policy is missing",
            "severity": "warning",
            "summary": "Your website does not send a Permissions-Policy header.",
            "why_it_matters": "Restricts access to sensitive browser hardware APIs like camera, mic, and payment.",
            "recommendation": "Add Permissions-Policy disabling unused capabilities.",
            "fix_snippet": {
                "language": "http",
                "label": "RECOMMENDED HEADER",
                "code": "Permissions-Policy: camera=(), microphone=(), geolocation=()",
            },
            "evidence": {"present": False},
        })

    # 7. Cross-Origin Isolation Headers (COOP / CORP / COEP) - Informational
    coop = headers.get("cross-origin-opener-policy", {})
    corp = headers.get("cross-origin-resource-policy", {})
    coep = headers.get("cross-origin-embedder-policy", {})
    configured_co = [
        name
        for name, obj in [("COOP", coop), ("CORP", corp), ("COEP", coep)]
        if obj.get("present")
    ]
    if configured_co:
        findings.append({
            "id": "cross_origin",
            "category": "browser_defense",
            "title": f"Cross-Origin isolation headers present ({', '.join(configured_co)})",
            "severity": "info",
            "summary": f"Detected {', '.join(configured_co)} response headers.",
            "why_it_matters": "Cross-origin isolation mitigates Spectre-style side-channel leaks and window opener hijacking.",
            "recommendation": "Verify COOP/CORP settings align with third-party OAuth popups or embeds.",
            "evidence": {
                "coop": coop.get("value"),
                "corp": corp.get("value"),
                "coep": coep.get("value"),
            },
        })
    else:
        findings.append({
            "id": "cross_origin",
            "category": "browser_defense",
            "title": "Cross-Origin isolation headers not set",
            "severity": "warning",
            "summary": "Cross-Origin-Opener-Policy (COOP) and Cross-Origin-Resource-Policy (CORP) were not detected.",
            "why_it_matters": "COOP and CORP protect browsing contexts and assets from cross-origin window or side-channel attacks.",
            "recommendation": "Consider adding Cross-Origin-Opener-Policy: same-origin where compatible.",
            "fix_snippet": {
                "language": "http",
                "label": "CROSS-ORIGIN HEADERS",
                "code": "Cross-Origin-Opener-Policy: same-origin\nCross-Origin-Resource-Policy: same-origin",
            },
            "evidence": {"coop": None, "corp": None, "coep": None},
        })

    # 8. Cookie Security Flags
    cookies = result.get("cookies", [])
    if not cookies:
        findings.append({
            "id": "cookies",
            "category": "browser_defense",
            "title": "No cookies set on landing response",
            "severity": "info",
            "summary": "The initial HTTPS response did not set any Set-Cookie headers.",
            "why_it_matters": "Stateless landing pages reduce CSRF and session-cookie exposure.",
            "recommendation": "Ensure authenticated endpoints enforce Secure, HttpOnly, and SameSite flags.",
            "evidence": {"cookie_count": 0},
        })
    else:
        insecure_cookies = [
            c["name"] for c in cookies if not c["secure"] or not c["httponly"] or not c["samesite"]
        ]
        missing_secure = [c["name"] for c in cookies if not c["secure"]]
        if missing_secure:
            findings.append({
                "id": "cookies",
                "category": "browser_defense",
                "title": "Cookies missing Secure flag",
                "severity": "critical",
                "summary": f"Cookies ({', '.join(missing_secure)}) lack the Secure attribute.",
                "why_it_matters": "Cookies without Secure can be transmitted over unencrypted HTTP connections.",
                "recommendation": "Set Secure, HttpOnly, and SameSite=Lax (or Strict) on all sensitive cookies.",
                "fix_snippet": {
                    "language": "http",
                    "label": "COOKIE ATTRIBUTES",
                    "code": "Set-Cookie: session=...; Path=/; Secure; HttpOnly; SameSite=Lax",
                },
                "evidence": {"cookies": cookies},
            })
        elif insecure_cookies:
            findings.append({
                "id": "cookies",
                "category": "browser_defense",
                "title": "Cookies missing HttpOnly or SameSite flags",
                "severity": "warning",
                "summary": f"Cookies ({', '.join(insecure_cookies)}) are missing HttpOnly or SameSite attributes.",
                "why_it_matters": "Missing HttpOnly allows JS access via XSS; missing SameSite increases CSRF risk.",
                "recommendation": "Add HttpOnly and SameSite=Lax/Strict where cookies do not require JS access.",
                "evidence": {"cookies": cookies},
            })
        else:
            findings.append({
                "id": "cookies",
                "category": "browser_defense",
                "title": "Cookie security attributes are configured",
                "severity": "info",
                "summary": f"All {len(cookies)} Set-Cookie header(s) include Secure, HttpOnly, and SameSite.",
                "why_it_matters": "Proper cookie flags protect sessions from XSS theft, CSRF, and plaintext leakage.",
                "recommendation": "Keep enforcing Secure, HttpOnly, and SameSite across all session cookies.",
                "evidence": {"cookies": cookies},
            })

    # 9. Server / Version Information Disclosure (Informational)
    disclosure = result.get("disclosure", {})
    leaked_versions = {
        k: v
        for k, v in disclosure.items()
        if k in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")
        or (k == "server" and any(ch.isdigit() for ch in v))
    }
    if leaked_versions:
        findings.append({
            "id": "info_disclosure",
            "category": "browser_defense",
            "title": "Server or runtime version disclosed in headers",
            "severity": "warning",
            "summary": (
                "Response headers reveal technology/version details: "
                + ", ".join(f"{k}={v}" for k, v in leaked_versions.items())
            ),
            "why_it_matters": "Exposing exact software versions helps attackers target known CVEs.",
            "recommendation": "Strip X-Powered-By and suppress detailed Server version banners.",
            "fix_snippet": {
                "language": "nginx",
                "label": "NGINX / EXPRESS HARDENING",
                "code": "server_tokens off;\n# Express.js: app.disable('x-powered-by');",
            },
            "evidence": {"disclosure": disclosure, "cdn_waf": result.get("cdn_waf", [])},
        })
    else:
        cdn = result.get("cdn_waf", [])
        findings.append({
            "id": "info_disclosure",
            "category": "browser_defense",
            "title": "Minimal server header disclosure",
            "severity": "info",
            "summary": (
                "No detailed runtime versions (like X-Powered-By or numbered Server banners) were leaked."
                + (f" Edge/CDN detected: {', '.join(cdn)}." if cdn else "")
            ),
            "why_it_matters": "Minimizing header banners reduces passive reconnaissance surface.",
            "recommendation": "Continue hiding framework versions in production responses.",
            "evidence": {"disclosure": disclosure, "cdn_waf": cdn},
        })

    # 10. CORS Policy Audit (Informational)
    cors = result.get("cors", {})
    acao = (cors.get("access_control_allow_origin") or "").strip()
    acac = (cors.get("access_control_allow_credentials") or "").strip()
    acao_low = acao.lower()
    acac_true = acac.lower() == "true"
    origin_sent = cors.get("origin_sent", "https://untrusted-origin.example")
    has_sensitive = bool(cors.get("has_sensitive_context"))
    cors_telemetry = {
        "origin_sent": origin_sent,
        "access_control_allow_origin": acao or None,
        "access_control_allow_credentials": acac or None,
        "has_sensitive_context": has_sensitive,
        "raw_headers": cors.get("raw_headers", {}),
    }

    if acao_low == origin_sent.lower() and acac_true:
        findings.append({
            "id": "cors_audit",
            "category": "browser_defense",
            "title": "CORS reflects arbitrary origins with credentials enabled",
            "severity": "critical",
            "status": "CRITICAL",
            "summary": (
                f"Access-Control-Allow-Origin reflected '{origin_sent}' alongside "
                "Access-Control-Allow-Credentials: true."
            ),
            "why_it_matters": (
                "Any malicious website can make authenticated cross-origin requests and read "
                "sensitive user data or CSRF tokens from victims' browsers."
            ),
            "recommendation": "Validate Origin against an explicit server-side allowlist; never reflect arbitrary origins with credentials.",
            "remediation": "Validate Origin against an explicit server-side allowlist; never reflect arbitrary origins with credentials.",
            "fix_snippet": {
                "language": "http",
                "label": "STRICT CORS ALLOWLIST",
                "code": "Access-Control-Allow-Origin: https://your-trusted-app.com\nVary: Origin",
            },
            "evidence": cors_telemetry,
            "raw_telemetry": cors_telemetry,
        })
    elif acao_low == "*" and acac_true:
        findings.append({
            "id": "cors_audit",
            "category": "browser_defense",
            "title": "CORS combines wildcard '*' with Allow-Credentials: true",
            "severity": "critical",
            "status": "CRITICAL",
            "summary": "Server returned Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true.",
            "why_it_matters": "Indicates a broken or unsafe credentialed cross-origin configuration.",
            "recommendation": "Remove Access-Control-Allow-Credentials or replace '*' with an explicit trusted origin.",
            "remediation": "Remove Access-Control-Allow-Credentials or replace '*' with an explicit trusted origin.",
            "evidence": cors_telemetry,
            "raw_telemetry": cors_telemetry,
        })
    elif acao_low == origin_sent.lower():
        findings.append({
            "id": "cors_audit",
            "category": "browser_defense",
            "title": "CORS reflects untrusted Origin header",
            "severity": "warning",
            "status": "WARNING",
            "summary": f"Access-Control-Allow-Origin dynamically reflected '{origin_sent}'.",
            "why_it_matters": "Dynamic origin reflection without an allowlist can expose internal or user-specific responses if credentials are ever enabled.",
            "recommendation": "Restrict Access-Control-Allow-Origin to explicit trusted origins and send Vary: Origin.",
            "remediation": "Restrict Access-Control-Allow-Origin to explicit trusted origins and send Vary: Origin.",
            "evidence": cors_telemetry,
            "raw_telemetry": cors_telemetry,
        })
    elif acao_low == "*" and has_sensitive:
        findings.append({
            "id": "cors_audit",
            "category": "browser_defense",
            "title": "Wildcard CORS ('*') exposed on sensitive/stateful response",
            "severity": "warning",
            "status": "WARNING",
            "summary": "Access-Control-Allow-Origin: * was returned alongside cookies, auth, or private cache headers.",
            "why_it_matters": "Permitting any origin to read responses from stateful or private endpoints risks data exposure.",
            "recommendation": "Scope Access-Control-Allow-Origin to specific trusted origins on authenticated or cookie-setting routes.",
            "remediation": "Scope Access-Control-Allow-Origin to specific trusted origins on authenticated or cookie-setting routes.",
            "evidence": cors_telemetry,
            "raw_telemetry": cors_telemetry,
        })
    elif acao_low == "*":
        findings.append({
            "id": "cors_audit",
            "category": "browser_defense",
            "title": "Public wildcard CORS ('*') configured",
            "severity": "info",
            "status": "INFO",
            "summary": "Access-Control-Allow-Origin: * is enabled on a stateless public response without credentials.",
            "why_it_matters": "Safe for purely public read-only assets, but ensure authenticated APIs do not inherit wildcard CORS.",
            "recommendation": "Keep wildcard CORS restricted strictly to public, unauthenticated resources.",
            "remediation": "Keep wildcard CORS restricted strictly to public, unauthenticated resources.",
            "evidence": cors_telemetry,
            "raw_telemetry": cors_telemetry,
        })
    else:
        findings.append({
            "id": "cors_audit",
            "category": "browser_defense",
            "title": "CORS policy restricts untrusted origins",
            "severity": "info",
            "status": "SECURE",
            "summary": (
                f"Untrusted origin '{origin_sent}' was not reflected"
                + (f" (ACAO: {acao})." if acao else " (no Access-Control-Allow-Origin returned).")
            ),
            "why_it_matters": "Restrictive CORS prevents unauthorized websites from reading cross-origin responses.",
            "recommendation": "Maintain strict origin allowlists across all API and application endpoints.",
            "remediation": "Maintain strict origin allowlists across all API and application endpoints.",
            "evidence": cors_telemetry,
            "raw_telemetry": cors_telemetry,
        })

    # Attach current_value / recommended_value diffs and WAF challenge annotations
    waf_info = result.get("waf_challenge") or {}
    waf_detected = bool(
        result.get("waf_challenge_detected") or waf_info.get("waf_challenge_detected")
    )
    waf_provider = waf_info.get("waf_provider") or "Edge WAF"
    waf_status = waf_info.get("waf_status_code") or result.get("status_code")

    header_diffs = {
        "hsts": (
            hsts.get("value") or "MISSING",
            "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
        ),
        "csp": (
            csp.get("value") or "MISSING",
            "Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'self'; base-uri 'self'",
        ),
        "x_content_type_options": (
            xcto.get("value") or "MISSING",
            "X-Content-Type-Options: nosniff",
        ),
        "clickjacking": (
            xfo.get("value")
            or ("CSP frame-ancestors" if has_frame_ancestors else "MISSING"),
            "X-Frame-Options: SAMEORIGIN; Content-Security-Policy: frame-ancestors 'self'",
        ),
        "referrer_policy": (
            ref.get("value") or "MISSING",
            "Referrer-Policy: strict-origin-when-cross-origin",
        ),
        "permissions_policy": (
            perm.get("value") or "MISSING",
            "Permissions-Policy: camera=(), microphone=(), geolocation=()",
        ),
        "cross_origin": (
            "; ".join(
                f"{k}={v}"
                for k, v in [
                    ("COOP", coop.get("value")),
                    ("CORP", corp.get("value")),
                    ("COEP", coep.get("value")),
                ]
                if v
            )
            or "MISSING",
            "Cross-Origin-Opener-Policy: same-origin; Cross-Origin-Resource-Policy: same-origin",
        ),
        "cookies": (
            (
                f"{len(cookies)} cookie(s) set"
                if cookies
                else "NONE SET"
            ),
            "Set-Cookie: session=...; Path=/; Secure; HttpOnly; SameSite=Lax",
        ),
        "info_disclosure": (
            ", ".join(f"{k}: {v}" for k, v in disclosure.items()) or "NONE DISCLOSED",
            "Strip X-Powered-By and versioned Server banners",
        ),
        "cors_audit": (
            (
                f"ACAO: {acao or 'NONE'}; ACAC: {acac or 'NONE'}"
                if (acao or acac)
                else "MISSING"
            ),
            "Access-Control-Allow-Origin: https://your-trusted-app.com; Vary: Origin",
        ),
    }

    waf_affected_ids = {
        "hsts",
        "csp",
        "x_content_type_options",
        "clickjacking",
        "referrer_policy",
        "permissions_policy",
        "cross_origin",
        "cors_audit",
    }

    for finding in findings:
        fid = finding.get("id")
        if fid in header_diffs:
            curr, rec = header_diffs[fid]
            finding["current_value"] = curr
            finding["recommended_value"] = rec
        if waf_detected and fid in waf_affected_ids:
            for key in ("evidence", "raw_telemetry"):
                if isinstance(finding.get(key), dict):
                    finding[key]["waf_challenge_detected"] = True
                    finding[key]["waf_provider"] = waf_provider
            if finding.get("severity") != "info":
                finding["summary"] = (
                    f"{finding['summary']} [WAF Interception: {waf_provider} returned an automated "
                    f"bot-challenge page (HTTP {waf_status}); missing header may reflect edge WAF policy "
                    "rather than origin configuration.]"
                )
                finding["recommendation"] = (
                    f"Verify origin response behind {waf_provider} WAF challenge: "
                    f"{finding['recommendation']}"
                )

    return findings
