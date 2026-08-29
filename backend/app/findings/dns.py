def interpret_spf(result: dict) -> dict:
    """Convert an SPF scanner result into a user-friendly finding."""

    if result.get("multiple"):
        return {
            "title": "Multiple SPF records found",
            "severity": "critical",
            "summary": "Your domain publishes more than one SPF record.",
            "why_it_matters": (
                "Multiple SPF records can cause receiving mail servers "
                "to treat your SPF configuration as invalid."
            ),
            "recommendation": (
                "Combine your SPF mechanisms into a single SPF record "
                "and remove the duplicate records."
            ),
        }

    if not result.get("present"):
        return {
            "title": "SPF is missing",
            "severity": "warning",
            "summary": "Your domain does not currently publish an SPF record.",
            "why_it_matters": (
                "Without SPF, attackers may have an easier time sending "
                "unauthorized email that appears to come from your domain."
            ),
            "recommendation": (
                "Ask your email or domain administrator to configure "
                "an SPF record for your domain."
            ),
        }

    if not result.get("valid"):
        return {
            "title": "SPF configuration may be invalid",
            "severity": "warning",
            "summary": "An SPF record exists, but it could not be validated.",
            "why_it_matters": (
                "An invalid SPF configuration may prevent receiving mail "
                "servers from correctly identifying authorized senders."
            ),
            "recommendation": (
                "Review the SPF record and make sure it contains a valid "
                "SPF policy."
            ),
        }

    policy = result.get("policy")

    if policy == "softfail":
        return {
            "title": "SPF uses a soft-fail policy",
            "severity": "warning",
            "summary": "Your SPF record uses the ~all soft-fail mechanism.",
            "why_it_matters": (
                "A soft-fail policy tells receiving servers that unauthorized "
                "messages should be treated with suspicion rather than rejected."
            ),
            "recommendation": (
                "If your email configuration is stable, consider using "
                "a stricter SPF policy such as -all."
            ),
        }

    if policy == "pass":
        return {
            "title": "SPF allows all senders",
            "severity": "critical",
            "summary": "Your SPF record ends with +all.",
            "why_it_matters": (
                "An SPF +all mechanism effectively authorizes any server "
                "to send email for your domain."
            ),
            "recommendation": (
                "Replace +all with a restrictive mechanism such as -all "
                "after verifying your authorized email senders."
            ),
        }

    return {
        "title": "SPF is configured",
        "severity": "info",
        "summary": "Your domain publishes a valid SPF record.",
        "why_it_matters": (
            "SPF helps receiving mail servers verify which systems "
            "are authorized to send email for your domain."
        ),
        "recommendation": (
            "Keep your SPF record maintained and ensure it reflects "
            "your current email providers."
        ),
    }


def interpret_dmarc(result: dict) -> dict:
    """Convert a DMARC scanner result into a user-friendly finding."""

    if not result.get("present"):
        return {
            "title": "DMARC is missing",
            "severity": "warning",
            "summary": "Your domain does not currently publish a DMARC record.",
            "why_it_matters": (
                "DMARC helps protect your domain from unauthorized email "
                "and can reduce the risk of domain spoofing."
            ),
            "recommendation": (
                "Ask your email or domain administrator to configure "
                "a DMARC record for your domain."
            ),
        }

    if not result.get("valid"):
        return {
            "title": "DMARC configuration may be invalid",
            "severity": "warning",
            "summary": "A DMARC record exists, but its policy could not be validated.",
            "why_it_matters": (
                "An invalid DMARC policy may prevent receiving mail servers "
                "from correctly enforcing your email authentication policy."
            ),
            "recommendation": (
                "Review the DMARC record and ensure it contains a valid "
                "p=none, p=quarantine, or p=reject policy."
            ),
        }

    policy = result.get("policy")

    if policy == "none":
        return {
            "title": "DMARC is in monitoring mode",
            "severity": "warning",
            "summary": (
                "Your domain has DMARC configured with a p=none policy."
            ),
            "why_it_matters": (
                "A p=none policy monitors authentication failures but "
                "does not instruct receiving servers to quarantine or reject "
                "unauthorized messages."
            ),
            "recommendation": (
                "Review your DMARC reports and consider moving to "
                "p=quarantine or p=reject when appropriate."
            ),
        }

    if policy == "quarantine":
        return {
            "title": "DMARC quarantine policy is enabled",
            "severity": "info",
            "summary": (
                "Your domain uses a DMARC p=quarantine policy."
            ),
            "why_it_matters": (
                "DMARC quarantine tells receiving servers to treat "
                "messages that fail authentication as suspicious."
            ),
            "recommendation": (
                "Continue monitoring DMARC reports and consider p=reject "
                "once your legitimate email sources are confirmed."
            ),
        }

    return {
        "title": "DMARC reject policy is enabled",
        "severity": "info",
        "summary": (
            "Your domain uses a strong DMARC p=reject policy."
        ),
        "why_it_matters": (
            "A reject policy provides strong protection against "
            "unauthorized messages using your domain."
        ),
        "recommendation": (
            "Keep monitoring DMARC reports and maintain the policy "
            "as your email infrastructure changes."
        ),
    }