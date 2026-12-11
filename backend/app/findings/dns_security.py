def interpret_dnssec(result: dict) -> dict:
    """Convert DNSSEC scan results into a normalized finding."""
    evidence = {
        "enabled": result.get("enabled"),
        "records": result.get("records", []),
        "error": result.get("error"),
    }

    if result.get("error"):
        return {
            "id": "dnssec",
            "category": "dns_security",
            "title": "DNSSEC check could not be completed",
            "severity": "warning",
            "summary": "SEC//SCAN could not determine whether DNSSEC is configured.",
            "why_it_matters": "DNSSEC protects DNS responses from spoofing and cache poisoning.",
            "recommendation": "Check your DNS provider and registrar DS delegation settings.",
            "evidence": evidence,
        }

    if result.get("enabled"):
        return {
            "id": "dnssec",
            "category": "dns_security",
            "title": "DNSSEC is enabled",
            "severity": "info",
            "summary": "Valid DS delegation record(s) found for DNSSEC signing.",
            "why_it_matters": "DNSSEC cryptographically authenticates DNS responses against tampering.",
            "recommendation": "Keep DS keys synchronized during DNS provider migrations.",
            "evidence": evidence,
        }

    return {
        "id": "dnssec",
        "category": "dns_security",
        "title": "DNSSEC is not enabled",
        "severity": "warning",
        "summary": "No DNSSEC DS delegation record was detected for this domain.",
        "why_it_matters": "Without DNSSEC, resolvers have less cryptographic defense against DNS spoofing.",
        "recommendation": "Enable DNSSEC through your DNS provider and add the DS record at your registrar.",
        "evidence": evidence,
    }


def interpret_caa(result: dict) -> dict:
    """Convert CAA scan results into a normalized finding."""
    evidence = {
        "present": result.get("present"),
        "issuers": result.get("issuers", []),
        "records": result.get("records", []),
        "error": result.get("error"),
    }

    if result.get("error"):
        return {
            "id": "caa",
            "category": "dns_security",
            "title": "CAA record check could not be completed",
            "severity": "warning",
            "summary": "SEC//SCAN could not check Certificate Authority Authorization records.",
            "why_it_matters": "CAA restricts which Certificate Authorities can issue certificates for your domain.",
            "recommendation": "Verify CAA records in your DNS zone.",
            "evidence": evidence,
        }

    if result.get("present"):
        issuers = result.get("issuers", [])
        return {
            "id": "caa",
            "category": "dns_security",
            "title": "CAA records are configured",
            "severity": "info",
            "summary": (
                "CAA restricts certificate issuance"
                + (f" to: {', '.join(issuers)}." if issuers else ".")
            ),
            "why_it_matters": "Prevents unauthorized Certificate Authorities from issuing certs for your domain.",
            "recommendation": "Keep CAA records aligned with the CAs your infrastructure uses.",
            "evidence": evidence,
        }

    return {
        "id": "caa",
        "category": "dns_security",
        "title": "CAA records are not configured",
        "severity": "warning",
        "summary": "No Certificate Authority Authorization (CAA) DNS records found.",
        "why_it_matters": "Any publicly trusted CA can issue a TLS certificate for your domain without CAA.",
        "recommendation": "Publish CAA records authorizing only your preferred CAs.",
        "fix_snippet": {
            "language": "dns",
            "label": "DNS CAA RECORD",
            "code": 'CAA @ 0 issue "letsencrypt.org"\nCAA @ 0 iodef "mailto:security@yourdomain.com"',
        },
        "evidence": evidence,
    }
