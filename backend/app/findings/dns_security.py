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


def interpret_subdomain_takeover(result: dict) -> dict:
    """Convert dangling CNAME / subdomain takeover probe results into a finding."""
    vulnerable = result.get("vulnerable", [])
    cloud_targets = result.get("cloud_targets", [])
    cnames = result.get("cnames", {})
    telemetry = {
        "hosts_checked": result.get("hosts_checked", []),
        "cnames": cnames,
        "cloud_targets": cloud_targets,
        "vulnerable": vulnerable,
    }

    if vulnerable:
        first = vulnerable[0]
        return {
            "id": "subdomain_takeover",
            "category": "dns_security",
            "title": f"Potential subdomain takeover on {first['host']} ({first['provider']})",
            "severity": "critical",
            "status": "CRITICAL",
            "summary": (
                f"{first['host']} points via CNAME to {first['cname']} ({first['provider']}), "
                "which returned an unclaimed-resource fingerprint."
            ),
            "why_it_matters": (
                "An attacker can register the unclaimed cloud app/bucket and serve malicious content "
                "or steal cookies on your domain."
            ),
            "recommendation": (
                f"Immediately remove the dangling CNAME record for {first['host']} or re-claim the "
                f"{first['provider']} resource."
            ),
            "remediation": (
                f"Immediately remove the dangling CNAME record for {first['host']} or re-claim the "
                f"{first['provider']} resource."
            ),
            "evidence": telemetry,
            "raw_telemetry": telemetry,
        }

    return {
        "id": "subdomain_takeover",
        "category": "dns_security",
        "title": "No dangling cloud CNAMEs detected",
        "severity": "info",
        "status": "SECURE",
        "summary": (
            f"Checked CNAMEs on {', '.join(result.get('hosts_checked', []))}; "
            + (
                f"verified {len(cloud_targets)} active cloud CNAME target(s) with no unclaimed fingerprint."
                if cloud_targets
                else "no dangling cloud service CNAMEs found."
            )
        ),
        "why_it_matters": "Removing unused DNS CNAMEs prevents attackers from claiming abandoned third-party endpoints.",
        "recommendation": "Audit DNS CNAME records whenever decommissioning external hosting or SaaS apps.",
        "remediation": "Audit DNS CNAME records whenever decommissioning external hosting or SaaS apps.",
        "evidence": telemetry,
        "raw_telemetry": telemetry,
    }


def interpret_ct_logs(result: dict) -> dict:
    """Convert crt.sh Certificate Transparency log intel into an informational finding."""
    subdomains = result.get("subdomains", [])
    wildcards = result.get("wildcards", [])
    issuers = result.get("issuers", [])
    available = result.get("available", False)

    if not available:
        return {
            "id": "ct_logs",
            "category": "dns_security",
            "title": "Certificate Transparency lookup unavailable",
            "severity": "info",
            "status": "INFO",
            "summary": result.get("error") or "crt.sh did not return CT log entries within 3.0s.",
            "why_it_matters": "CT logs reveal historical and active certificates issued for your domain and subdomains.",
            "recommendation": "Review your domain's CT logs periodically to detect unexpected certificate issuance.",
            "remediation": "Review your domain's CT logs periodically to detect unexpected certificate issuance.",
            "evidence": result,
            "raw_telemetry": result,
        }

    return {
        "id": "ct_logs",
        "category": "dns_security",
        "title": f"Certificate Transparency intel ({len(subdomains)} subdomain(s), {len(issuers)} CA(s))",
        "severity": "info",
        "status": "INFO",
        "summary": (
            f"Observed {result.get('total_certs_observed', 0)} CT log entries: "
            f"{len(subdomains)} unique subdomain(s), {len(wildcards)} wildcard(s), "
            f"CAs: {', '.join(issuers[:5]) if issuers else 'none parsed'}."
        ),
        "why_it_matters": "Public CT logs expose subdomain footprints and show whether unauthorized CAs have issued certificates.",
        "recommendation": "Monitor CT logs alongside CAA records to catch rogue certificate issuance early.",
        "remediation": "Monitor CT logs alongside CAA records to catch rogue certificate issuance early.",
        "evidence": result,
        "raw_telemetry": result,
    }


def interpret_asn_info(result: dict) -> dict:
    """Convert Cymru ASN DNS lookup results into an informational finding."""
    if not result.get("available"):
        return {
            "id": "asn_intel",
            "category": "dns_security",
            "title": "ASN & hosting provider lookup unavailable",
            "severity": "info",
            "status": "INFO",
            "summary": result.get("error") or "Could not resolve ASN metadata via Cymru DNS.",
            "why_it_matters": "Identifying the hosting ASN and BGP prefix helps verify expected cloud/CDN infrastructure.",
            "recommendation": "Verify IP ownership and BGP routing via your DNS/hosting provider.",
            "remediation": "Verify IP ownership and BGP routing via your DNS/hosting provider.",
            "evidence": result,
            "raw_telemetry": result,
        }

    asn = result.get("asn")
    org = result.get("org_name") or "Unknown Organization"
    cc = result.get("country_code") or "N/A"
    prefix = result.get("bgp_prefix") or "N/A"

    return {
        "id": "asn_intel",
        "category": "dns_security",
        "title": f"Hosted on AS{asn} ({org})",
        "severity": "info",
        "status": "INFO",
        "summary": f"IP {result.get('ip')} routes via AS{asn} ({org}), prefix {prefix} ({cc}).",
        "why_it_matters": "Confirming the Autonomous System and BGP prefix helps detect unexpected origin routing or third-party hosting.",
        "recommendation": "Ensure the resolved ASN matches your expected CDN, cloud, or origin hosting provider.",
        "remediation": "Ensure the resolved ASN matches your expected CDN, cloud, or origin hosting provider.",
        "evidence": result,
        "raw_telemetry": result,
    }
