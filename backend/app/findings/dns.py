def interpret_spf(result: dict, mx_result: dict | None = None) -> dict:
    """Convert an SPF scanner result into an actionable finding."""
    has_mx = mx_result.get("has_mx") if mx_result else True
    evidence = {
        "present": result.get("present"),
        "valid": result.get("valid"),
        "multiple": result.get("multiple"),
        "policy": result.get("policy"),
        "lookup_count": result.get("lookup_count"),
        "records": result.get("records", []),
        "mx_present": has_mx,
        "error": result.get("error"),
    }

    if result.get("multiple"):
        return {
            "id": "spf",
            "category": "email_auth",
            "title": "Multiple SPF records found",
            "severity": "critical",
            "summary": "Your domain publishes more than one v=spf1 TXT record.",
            "why_it_matters": "RFC 7208 invalidates SPF completely when multiple SPF records exist.",
            "recommendation": "Merge all authorized senders into a single v=spf1 TXT record.",
            "evidence": evidence,
        }

    if not result.get("present"):
        return {
            "id": "spf",
            "category": "email_auth",
            "title": "SPF is missing",
            "severity": "warning",
            "summary": (
                "No SPF record found."
                + (" (Note: no MX records detected; publish 'v=spf1 -all' if this domain should not send mail.)" if not has_mx else "")
            ),
            "why_it_matters": "Without SPF, attackers can more easily spoof emails from your domain.",
            "recommendation": "Publish a TXT SPF record listing authorized mail servers or 'v=spf1 -all' for non-sending domains.",
            "fix_snippet": {
                "language": "dns",
                "label": "DNS TXT RECORD",
                "code": 'TXT @ "v=spf1 -all"  # or include:_spf.yourprovider.com ~all',
            },
            "evidence": evidence,
        }

    if not result.get("valid"):
        return {
            "id": "spf",
            "category": "email_auth",
            "title": "SPF configuration may be invalid",
            "severity": "warning",
            "summary": "An SPF record exists, but could not be validated.",
            "why_it_matters": "Invalid SPF syntax causes receiving mail servers to skip sender verification.",
            "recommendation": "Review your SPF TXT record syntax.",
            "evidence": evidence,
        }

    policy = result.get("policy")
    lookups = result.get("lookup_count", 0)

    if policy == "pass":
        return {
            "id": "spf",
            "category": "email_auth",
            "title": "SPF allows all senders (+all)",
            "severity": "critical",
            "summary": "Your SPF record ends with +all, authorizing every IP on the internet.",
            "why_it_matters": "Any third party can send authenticated email claiming to be your domain.",
            "recommendation": "Immediately replace +all with -all (hardfail) or ~all (softfail).",
            "fix_snippet": {
                "language": "dns",
                "label": "STRICT SPF RECORD",
                "code": 'TXT @ "v=spf1 include:_spf.example.com -all"',
            },
            "evidence": evidence,
        }

    if lookups > 10:
        return {
            "id": "spf",
            "category": "email_auth",
            "title": f"SPF exceeds 10-DNS-lookup limit ({lookups} detected)",
            "severity": "critical",
            "summary": (
                f"Your SPF record references {lookups} DNS lookup mechanisms, exceeding RFC 7208's limit of 10."
            ),
            "why_it_matters": "Exceeding 10 lookups causes receiving mail servers to return PermError and fail SPF.",
            "recommendation": "Flatten redundant include: mechanisms or consolidate email sending services.",
            "evidence": evidence,
        }

    if policy == "neutral":
        return {
            "id": "spf",
            "category": "email_auth",
            "title": "SPF uses a neutral policy (?all)",
            "severity": "warning",
            "summary": "Your SPF record ends with ?all, which neither passes nor fails unauthorized senders.",
            "why_it_matters": "A neutral policy offers virtually no spoofing protection.",
            "recommendation": "Tighten ?all to ~all while testing, then move to -all.",
            "evidence": evidence,
        }

    if policy == "softfail":
        return {
            "id": "spf",
            "category": "email_auth",
            "title": "SPF uses a soft-fail policy (~all)",
            "severity": "warning",
            "summary": f"Valid SPF record with ~all soft-fail ({lookups}/10 DNS lookups).",
            "why_it_matters": "Soft-fail marks unauthorized senders as suspicious rather than outright rejecting them.",
            "recommendation": "Consider upgrading ~all to -all once all legitimate senders are verified.",
            "evidence": evidence,
        }

    return {
        "id": "spf",
        "category": "email_auth",
        "title": "SPF is configured securely",
        "severity": "info",
        "summary": f"Valid SPF record with policy '{policy or 'configured'}' ({lookups}/10 DNS lookups).",
        "why_it_matters": "SPF helps receiving servers reject unauthorized mail senders.",
        "recommendation": "Keep SPF updated whenever email providers change.",
        "evidence": evidence,
    }


def interpret_dmarc(result: dict) -> dict:
    """Convert a DMARC scanner result into an actionable finding."""
    evidence = {
        "present": result.get("present"),
        "valid": result.get("valid"),
        "policy": result.get("policy"),
        "subdomain_policy": result.get("subdomain_policy"),
        "pct": result.get("pct"),
        "rua": result.get("rua", []),
        "records": result.get("records", []),
        "error": result.get("error"),
    }

    if not result.get("present"):
        return {
            "id": "dmarc",
            "category": "email_auth",
            "title": "DMARC is missing",
            "severity": "warning",
            "summary": "Your domain does not publish a _dmarc TXT record.",
            "why_it_matters": "Without DMARC, receiving servers lack alignment rules and spoofing reports.",
            "recommendation": "Publish a DMARC record starting with p=none and a rua= reporting address.",
            "fix_snippet": {
                "language": "dns",
                "label": "DNS _dmarc TXT RECORD",
                "code": 'TXT _dmarc "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com; adkim=s; aspf=s"',
            },
            "evidence": evidence,
        }

    if not result.get("valid"):
        return {
            "id": "dmarc",
            "category": "email_auth",
            "title": "DMARC configuration may be invalid",
            "severity": "warning",
            "summary": "A DMARC record exists, but its policy could not be validated.",
            "why_it_matters": "Malformed DMARC records are ignored by receiving mail servers.",
            "recommendation": "Ensure the record starts with v=DMARC1 and defines p=none, p=quarantine, or p=reject.",
            "evidence": evidence,
        }

    policy = result.get("policy")
    pct = result.get("pct", 100)

    if policy == "none":
        return {
            "id": "dmarc",
            "category": "email_auth",
            "title": "DMARC is in monitoring mode (p=none)",
            "severity": "warning",
            "summary": "Your domain publishes DMARC with p=none, which monitors without blocking spoofed email.",
            "why_it_matters": "Phishing emails spoofing your domain will still be delivered.",
            "recommendation": "Review aggregate reports (rua) and upgrade to p=quarantine or p=reject.",
            "fix_snippet": {
                "language": "dns",
                "label": "ENFORCING DMARC",
                "code": 'TXT _dmarc "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@yourdomain.com"',
            },
            "evidence": evidence,
        }

    if pct < 100:
        return {
            "id": "dmarc",
            "category": "email_auth",
            "title": f"DMARC policy ({policy}) only applies to {pct}% of traffic",
            "severity": "warning",
            "summary": f"DMARC is set to p={policy}, but pct={pct} leaves {100 - pct}% unenforced.",
            "why_it_matters": "Partial enforcement reduces protection against domain spoofing.",
            "recommendation": "Ramp pct=100 once mail delivery reports look clean.",
            "evidence": evidence,
        }

    if policy == "quarantine":
        return {
            "id": "dmarc",
            "category": "email_auth",
            "title": "DMARC quarantine policy is enabled",
            "severity": "info",
            "summary": "Your domain enforces DMARC p=quarantine at 100%.",
            "why_it_matters": "Unauthenticated emails are sent to spam/quarantine.",
            "recommendation": "Consider moving to p=reject once legitimate senders are confirmed.",
            "evidence": evidence,
        }

    return {
        "id": "dmarc",
        "category": "email_auth",
        "title": "DMARC reject policy is enabled",
        "severity": "info",
        "summary": "Your domain enforces the strongest DMARC policy (p=reject).",
        "why_it_matters": "Unauthorized messages spoofing your domain are rejected outright.",
        "recommendation": "Keep monitoring DMARC aggregate reports as mail services evolve.",
        "evidence": evidence,
    }


def interpret_email_transport(result: dict) -> dict:
    """Convert MTA-STS, TLS-RPT, and BIMI results into an informational finding."""
    mta = result.get("mta_sts_present", False)
    rpt = result.get("tls_rpt_present", False)
    bimi = result.get("bimi_present", False)
    enabled = [n for n, v in [("MTA-STS", mta), ("TLS-RPT", rpt), ("BIMI", bimi)] if v]

    if mta and rpt:
        return {
            "id": "email_transport",
            "category": "email_auth",
            "title": f"Email transport security enabled ({', '.join(enabled)})",
            "severity": "info",
            "summary": f"Detected {', '.join(enabled)} DNS policies for encrypted SMTP delivery.",
            "why_it_matters": "MTA-STS and TLS-RPT enforce TLS encryption on inbound email and report downgrade attempts.",
            "recommendation": "Keep your MTA-STS policy file hosted over HTTPS and monitor TLS-RPT reports.",
            "evidence": result,
        }

    return {
        "id": "email_transport",
        "category": "email_auth",
        "title": "MTA-STS / TLS-RPT not fully configured",
        "severity": "warning",
        "summary": (
            f"Configured: {', '.join(enabled) if enabled else 'none'}. "
            "MTA-STS enforces TLS for inbound SMTP traffic."
        ),
        "why_it_matters": "Without MTA-STS, opportunistic SMTP TLS can be downgraded to plaintext.",
        "recommendation": "Publish _mta-sts and _smtp._tls TXT records along with an HTTPS policy file.",
        "fix_snippet": {
            "language": "dns",
            "label": "MTA-STS & TLS-RPT RECORDS",
            "code": 'TXT _mta-sts "v=STSv1; id=20261201"\nTXT _smtp._tls "v=TLSRPTv1; rua=mailto:tlsrpt@yourdomain.com"',
        },
        "evidence": result,
    }


def interpret_dkim(result: dict, mx_result: dict | None = None) -> dict:
    """Convert DKIM selector discovery results into an informational finding."""
    discovered = result.get("discovered", [])
    active = [item for item in discovered if item.get("public_key_present")]
    has_mx = mx_result.get("has_mx") if mx_result else False

    telemetry = {
        "selectors_checked": result.get("selectors_checked", []),
        "active_selectors": [item["selector"] for item in active],
        "discovered": discovered,
        "mx_present": has_mx,
    }

    if active:
        desc = ", ".join(
            f"{item['selector']} ({item['key_type']}"
            + (f" {item['key_bits']}-bit" if item.get("key_bits") else "")
            + ")"
            for item in active
        )
        weak_rsa = any(
            item["key_type"] == "rsa"
            and item.get("key_bits") is not None
            and item["key_bits"] < 2048
            for item in active
        )
        if weak_rsa:
            return {
                "id": "dkim",
                "category": "email_auth",
                "title": f"DKIM active but uses < 2048-bit RSA key ({desc})",
                "severity": "warning",
                "status": "WARNING",
                "summary": f"Discovered DKIM selector(s): {desc}. At least one RSA key appears shorter than 2048 bits.",
                "why_it_matters": "1024-bit RSA DKIM keys provide weaker cryptographic assurance against forging.",
                "recommendation": "Rotate DKIM keys to 2048-bit RSA or Ed25519 via your mail provider.",
                "remediation": "Rotate DKIM keys to 2048-bit RSA or Ed25519 via your mail provider.",
                "evidence": telemetry,
                "raw_telemetry": telemetry,
            }

        return {
            "id": "dkim",
            "category": "email_auth",
            "title": f"DKIM active ({len(active)} selector(s) discovered)",
            "severity": "info",
            "status": "SECURE",
            "summary": f"Discovered active DKIM key(s): {desc}.",
            "why_it_matters": "DKIM cryptographically signs outbound email so recipients can verify authenticity.",
            "recommendation": "Rotate DKIM keys periodically and keep selectors aligned with active senders.",
            "remediation": "Rotate DKIM keys periodically and keep selectors aligned with active senders.",
            "evidence": telemetry,
            "raw_telemetry": telemetry,
        }

    if has_mx:
        return {
            "id": "dkim",
            "category": "email_auth",
            "title": "No common DKIM selectors found for mail-enabled domain",
            "severity": "warning",
            "status": "WARNING",
            "summary": (
                "Domain publishes MX records, but none of the common DKIM selectors "
                f"({', '.join(result.get('selectors_checked', []))}) resolved with an active key."
            ),
            "why_it_matters": "Without DKIM signing, outbound mail relies solely on SPF and is more likely to fail DMARC alignment.",
            "recommendation": "Enable DKIM signing in your email provider and publish the TXT record under <selector>._domainkey.",
            "remediation": "Enable DKIM signing in your email provider and publish the TXT record under <selector>._domainkey.",
            "fix_snippet": {
                "language": "dns",
                "label": "DKIM TXT RECORD TEMPLATE",
                "code": 'TXT selector1._domainkey "v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A..."',
            },
            "evidence": telemetry,
            "raw_telemetry": telemetry,
        }

    return {
        "id": "dkim",
        "category": "email_auth",
        "title": "No common DKIM selectors detected (no MX records)",
        "severity": "info",
        "status": "INFO",
        "summary": "No MX records or common DKIM selector TXT records were found.",
        "why_it_matters": "Non-sending domains without MX records typically do not publish DKIM keys (though custom selectors may still exist).",
        "recommendation": "If this domain sends transactional or marketing email, ensure DKIM is configured.",
        "remediation": "If this domain sends transactional or marketing email, ensure DKIM is configured.",
        "evidence": telemetry,
        "raw_telemetry": telemetry,
    }


def evaluate_spoofing_matrix(
    mx_result: dict,
    spf_result: dict,
    dkim_result: dict,
    dmarc_result: dict,
) -> dict:
    """Compute a structured Email Spoofing Risk Matrix from MX, SPF, DKIM, and DMARC."""
    has_mx = bool(mx_result.get("has_mx"))
    mx_records = mx_result.get("records") or []
    is_null_mx = any(
        rec.strip() == "0 ." or rec.strip().endswith(" .")
        for rec in mx_records
    )

    spf_valid = bool(spf_result.get("present") and spf_result.get("valid"))
    spf_policy = spf_result.get("policy")
    spf_strict = spf_valid and spf_policy == "hardfail"
    spf_aligned = spf_valid and spf_policy in ("hardfail", "softfail")

    dkim_active = any(
        item.get("public_key_present")
        for item in (dkim_result.get("discovered") or [])
    )

    dmarc_valid = bool(dmarc_result.get("present") and dmarc_result.get("valid"))
    dmarc_policy = dmarc_result.get("policy") if dmarc_valid else None
    dmarc_sp = dmarc_result.get("subdomain_policy") if dmarc_valid else None

    if dmarc_policy == "reject" and (spf_aligned or dkim_active):
        direct_spoofing = "PROTECTED"
    elif dmarc_policy in ("quarantine", "reject"):
        direct_spoofing = "PARTIAL"
    else:
        direct_spoofing = "VULNERABLE"

    effective_sp = dmarc_sp or dmarc_policy
    subdomain_spoofing = "PROTECTED" if effective_sp == "reject" else "VULNERABLE"

    # Parked / non-mail domain risk: no active MX (or Null MX missing) and lacks v=spf1 -all + p=reject
    non_mail_domain = (not has_mx) or is_null_mx
    parked_hardened = is_null_mx and spf_strict and dmarc_policy == "reject"
    if non_mail_domain and not (spf_strict and dmarc_policy == "reject"):
        parked_risk = "WARNING"
    elif non_mail_domain and not is_null_mx:
        parked_risk = "WARNING"
    else:
        parked_risk = "PROTECTED" if parked_hardened or has_mx else "WARNING"

    return {
        "direct_domain_spoofing": direct_spoofing,
        "subdomain_spoofing": subdomain_spoofing,
        "parked_domain_risk": parked_risk,
        "signals": {
            "has_mx": has_mx,
            "null_mx": is_null_mx,
            "spf_strict_hardfail": spf_strict,
            "dkim_active": dkim_active,
            "dmarc_policy": dmarc_policy,
            "dmarc_subdomain_policy": dmarc_sp,
        },
    }


def interpret_spoofing_matrix(
    mx_result: dict,
    spf_result: dict,
    dkim_result: dict,
    dmarc_result: dict,
) -> dict:
    """Convert the Email Spoofing Risk Matrix into an informational finding."""
    matrix = evaluate_spoofing_matrix(mx_result, spf_result, dkim_result, dmarc_result)
    direct = matrix["direct_domain_spoofing"]
    sub = matrix["subdomain_spoofing"]
    parked = matrix["parked_domain_risk"]
    telemetry = {"spoofing_matrix": matrix}

    if direct == "PROTECTED" and sub == "PROTECTED" and parked != "WARNING":
        return {
            "id": "email_spoofing_matrix",
            "category": "email_auth",
            "title": "Email spoofing matrix: protected across domain & subdomains",
            "severity": "info",
            "status": "SECURE",
            "summary": (
                f"Direct spoofing: {direct}, Subdomain spoofing: {sub}, Parked domain risk: {parked}."
            ),
            "why_it_matters": "Aligned SPF/DKIM with DMARC p=reject prevents attackers from forging your root domain or subdomains.",
            "recommendation": "Keep DMARC enforcement at p=reject (with sp=reject) and monitor aggregate reports.",
            "remediation": "Keep DMARC enforcement at p=reject (with sp=reject) and monitor aggregate reports.",
            "evidence": telemetry,
            "raw_telemetry": telemetry,
        }

    is_vulnerable = direct == "VULNERABLE" or sub == "VULNERABLE" or parked == "WARNING"
    return {
        "id": "email_spoofing_matrix",
        "category": "email_auth",
        "title": f"Email spoofing risk matrix ({direct} direct / {sub} subdomain)",
        "severity": "warning" if is_vulnerable else "info",
        "status": "WARNING" if is_vulnerable else "INFO",
        "summary": (
            f"Direct domain spoofing: {direct} | Subdomain spoofing: {sub} | Parked domain risk: {parked}."
        ),
        "why_it_matters": (
            "Without DMARC p=reject (plus sp=reject) and aligned SPF/DKIM—or Null MX + 'v=spf1 -all' "
            "for non-sending domains—attackers can spoof emails from your domain or unused subdomains."
        ),
        "recommendation": (
            "Enforce DMARC p=reject; sp=reject with aligned SPF/DKIM, or publish Null MX (MX 0 .) "
            "and 'v=spf1 -all' on non-mail domains."
        ),
        "remediation": (
            "Enforce DMARC p=reject; sp=reject with aligned SPF/DKIM, or publish Null MX (MX 0 .) "
            "and 'v=spf1 -all' on non-mail domains."
        ),
        "fix_snippet": {
            "language": "dns",
            "label": "NON-SENDING / ENFORCED EMAIL DNS",
            "code": 'MX @ 0 .\nTXT @ "v=spf1 -all"\nTXT _dmarc "v=DMARC1; p=reject; sp=reject"',
        },
        "evidence": telemetry,
        "raw_telemetry": telemetry,
    }
