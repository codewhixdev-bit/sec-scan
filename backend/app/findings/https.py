def interpret_https(result: dict) -> dict:
    """
    Convert raw HTTPS scanner results into a human-readable security finding.
    """

    if not result["https_available"]:
        return {
            "title": "HTTPS is not available",
            "severity": "critical",
            "summary": "Your website could not be reached using HTTPS.",
            "why_it_matters": (
                "HTTPS encrypts information exchanged between visitors "
                "and your website."
            ),
            "recommendation": (
                "Enable HTTPS on your website and install a valid TLS certificate."
            ),
        }

    if result["http_available"] and not result["http_redirects_to_https"]:
        return {
            "title": "HTTP does not redirect to HTTPS",
            "severity": "warning",
            "summary": (
                "Your website supports HTTPS, but HTTP requests are not "
                "redirected to the secure version."
            ),
            "why_it_matters": (
                "Visitors who use the HTTP version may communicate with "
                "your website without encryption."
            ),
            "recommendation": (
                "Configure your web server to permanently redirect HTTP "
                "requests to HTTPS."
            ),
        }

    return {
        "title": "HTTPS is configured correctly",
        "severity": "info",
        "summary": (
            "Your website is available over HTTPS and HTTP requests "
            "redirect to HTTPS."
        ),
        "why_it_matters": (
            "HTTPS helps protect information exchanged between visitors "
            "and your website."
        ),
        "recommendation": (
            "Keep HTTPS enabled and continue redirecting HTTP traffic to HTTPS."
        ),
    }