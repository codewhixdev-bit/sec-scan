def interpret_dnssec(result: dict) -> dict:
    """
    Convert DNSSEC scan results into a normalized finding.
    """

    if result.get("error"):
        return {
            "title": "DNSSEC check could not be completed",
            "severity": "warning",
            "summary": "SEC//SCAN could not reliably determine whether DNSSEC is configured for this domain.",
            "why_it_matters": (
                "DNSSEC helps protect DNS records from certain types of "
                "forgery and manipulation."
            ),
            "recommendation": (
                "Check your DNS provider configuration and verify whether "
                "DNSSEC should be enabled for this domain."
            ),
        }

    if result.get("enabled"):
        return {
            "title": "DNSSEC is enabled",
            "severity": "info",
            "summary": (
                "Your domain appears to use DNSSEC protection."
            ),
            "why_it_matters": (
                "DNSSEC helps protect DNS responses against tampering "
                "and forged DNS data."
            ),
            "recommendation": (
                "Keep DNSSEC enabled and ensure DS records remain correctly "
                "configured with your domain registrar."
            ),
        }

    return {
        "title": "DNSSEC is not enabled",
        "severity": "warning",
        "summary": (
            "No DNSSEC delegation was detected for this domain."
        ),
        "why_it_matters": (
            "Without DNSSEC, DNS responses may have less protection "
            "against certain DNS spoofing and manipulation attacks."
        ),
        "recommendation": (
            "Consider enabling DNSSEC through your domain registrar "
            "and DNS provider if it is supported."
        ),
    }


def interpret_caa(result: dict) -> dict:
    """
    Convert CAA scan results into a normalized finding.
    """

    if result.get("error"):
        return {
            "title": "CAA record check could not be completed",
            "severity": "warning",
            "summary": (
                "SEC//SCAN could not reliably check Certificate Authority "
                "Authorization records."
            ),
            "why_it_matters": (
                "CAA records help control which certificate authorities "
                "are allowed to issue certificates for your domain."
            ),
            "recommendation": (
                "Check your DNS configuration and verify your CAA records."
            ),
        }

    if result.get("present"):
        return {
            "title": "CAA records are configured",
            "severity": "info",
            "summary": (
                "Your domain publishes Certificate Authority Authorization records."
            ),
            "why_it_matters": (
                "CAA records help restrict which certificate authorities "
                "can issue TLS certificates for your domain."
            ),
            "recommendation": (
                "Keep your CAA records updated to reflect the certificate "
                "authorities you trust."
            ),
        }

    return {
        "title": "CAA records are not configured",
        "severity": "warning",
        "summary": (
            "Your domain does not publish Certificate Authority Authorization records."
        ),
        "why_it_matters": (
            "Without CAA records, there are fewer DNS-level restrictions "
            "on which certificate authorities may issue certificates for your domain."
        ),
        "recommendation": (
            "Consider adding CAA records to restrict certificate issuance "
            "to trusted certificate authorities."
        ),
    }