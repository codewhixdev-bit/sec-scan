def interpret_headers(result: dict) -> list:
    findings = []

    # --------------------------------------------------
    # Headers unavailable
    # --------------------------------------------------

    if not result["available"]:
        findings.append({
            "title": "Security headers could not be checked",
            "severity": "warning",
            "summary": (
                "We could not retrieve the website's HTTP response headers."
            ),
            "why_it_matters": (
                "Without being able to inspect the headers, we cannot "
                "determine whether important browser security protections "
                "are configured."
            ),
            "recommendation": (
                "Make sure the website is reachable over HTTPS and try "
                "the scan again."
            ),
        })

        return findings

    headers = result["headers"]

    # --------------------------------------------------
    # HSTS
    # --------------------------------------------------

    if headers["strict-transport-security"]["present"]:
        findings.append({
            "title": "HSTS is enabled",
            "severity": "info",
            "summary": (
                "Your website tells browsers to use HTTPS for future visits."
            ),
            "why_it_matters": (
                "HSTS helps prevent browsers from falling back to an "
                "insecure HTTP connection."
            ),
            "recommendation": (
                "Keep HSTS enabled and review its configuration periodically."
            ),
        })
    else:
        findings.append({
            "title": "HSTS is missing",
            "severity": "warning",
            "summary": (
                "Your website does not currently send a "
                "Strict-Transport-Security header."
            ),
            "why_it_matters": (
                "HSTS can help prevent browsers from connecting to your "
                "website over an insecure HTTP connection."
            ),
            "recommendation": (
                "Ask your website administrator or hosting provider to "
                "configure the Strict-Transport-Security header."
            ),
        })

    # --------------------------------------------------
    # Content Security Policy
    # --------------------------------------------------

    if headers["content-security-policy"]["present"]:
        findings.append({
            "title": "Content Security Policy is configured",
            "severity": "info",
            "summary": (
                "Your website sends a Content-Security-Policy header."
            ),
            "why_it_matters": (
                "CSP can reduce the impact of certain cross-site scripting "
                "and content-injection attacks."
            ),
            "recommendation": (
                "Keep the policy maintained and review it when your "
                "website changes."
            ),
        })
    else:
        findings.append({
            "title": "Content Security Policy is missing",
            "severity": "warning",
            "summary": (
                "Your website does not currently send a "
                "Content-Security-Policy header."
            ),
            "why_it_matters": (
                "A Content Security Policy can provide an additional layer "
                "of protection against certain browser-based attacks."
            ),
            "recommendation": (
                "Ask your website developer to review whether a "
                "Content-Security-Policy can be safely added."
            ),
        })

    # --------------------------------------------------
    # X-Content-Type-Options
    # --------------------------------------------------

    if headers["x-content-type-options"]["present"]:
        findings.append({
            "title": "Content type protection is enabled",
            "severity": "info",
            "summary": (
                "Your website sends the X-Content-Type-Options header."
            ),
            "why_it_matters": (
                "This helps prevent browsers from incorrectly interpreting "
                "some resources as a different content type."
            ),
            "recommendation": (
                "Keep X-Content-Type-Options configured with a secure value."
            ),
        })
    else:
        findings.append({
            "title": "X-Content-Type-Options is missing",
            "severity": "warning",
            "summary": (
                "Your website does not currently send the "
                "X-Content-Type-Options header."
            ),
            "why_it_matters": (
                "This header can help prevent certain types of "
                "content-type confusion in browsers."
            ),
            "recommendation": (
                "Ask your website administrator to add "
                "X-Content-Type-Options: nosniff."
            ),
        })

    # --------------------------------------------------
    # Referrer Policy
    # --------------------------------------------------

    if headers["referrer-policy"]["present"]:
        findings.append({
            "title": "Referrer Policy is configured",
            "severity": "info",
            "summary": (
                "Your website specifies how referrer information "
                "should be shared."
            ),
            "why_it_matters": (
                "A suitable Referrer-Policy can reduce unnecessary "
                "information being shared with other websites."
            ),
            "recommendation": (
                "Keep the policy configured and review it when your "
                "website changes."
            ),
        })
    else:
        findings.append({
            "title": "Referrer Policy is missing",
            "severity": "warning",
            "summary": (
                "Your website does not currently specify a "
                "Referrer-Policy."
            ),
            "why_it_matters": (
                "Without an explicit policy, your website may share more "
                "referrer information than necessary."
            ),
            "recommendation": (
                "Ask your website administrator to configure an "
                "appropriate Referrer-Policy."
            ),
        })

    # --------------------------------------------------
    # Permissions Policy
    # --------------------------------------------------

    if headers["permissions-policy"]["present"]:
        findings.append({
            "title": "Permissions Policy is configured",
            "severity": "info",
            "summary": (
                "Your website sends a Permissions-Policy header."
            ),
            "why_it_matters": (
                "Permissions Policy can restrict access to certain browser "
                "features such as the camera, microphone, and location."
            ),
            "recommendation": (
                "Keep the policy aligned with the browser features "
                "your website needs."
            ),
        })
    else:
        findings.append({
            "title": "Permissions Policy is missing",
            "severity": "warning",
            "summary": (
                "Your website does not currently send a "
                "Permissions-Policy header."
            ),
            "why_it_matters": (
                "Permissions Policy provides an additional layer of "
                "control over browser features available to web pages."
            ),
            "recommendation": (
                "Ask your website developer whether a Permissions-Policy "
                "should be configured for your website."
            ),
        })

    return findings