def interpret_tls(result: dict) -> dict:
    """
    Convert raw TLS scanner results into a human-readable security finding.
    """

    if not result.get("valid"):
        return {
            "title": "TLS certificate could not be validated",
            "severity": "critical",
            "summary": (
                "We could not establish a trusted TLS connection "
                "to your website."
            ),
            "why_it_matters": (
                "A problem with the TLS certificate can cause browser "
                "security warnings and prevent visitors from securely "
                "accessing the website."
            ),
            "recommendation": (
                "Check that your TLS certificate is installed correctly, "
                "is not expired, and is valid for your domain."
            ),
        }

    days_remaining = result.get("days_remaining")

    if days_remaining is not None and days_remaining <= 14:
        return {
            "title": "TLS certificate expires soon",
            "severity": "warning",
            "summary": (
                f"Your TLS certificate expires in {days_remaining} days."
            ),
            "why_it_matters": (
                "If the certificate expires, visitors may see browser "
                "security warnings and HTTPS may stop working normally."
            ),
            "recommendation": (
                "Renew the TLS certificate before its expiration date."
            ),
        }

    return {
        "title": "TLS certificate is valid",
        "severity": "info",
        "summary": (
            "Your website has a valid TLS certificate that is currently "
            "trusted and available for the domain."
        ),
        "why_it_matters": (
            "A valid TLS certificate helps browsers establish a trusted "
            "encrypted connection to your website."
        ),
        "recommendation": (
            "Keep the certificate renewed before its expiration date."
        ),
    }