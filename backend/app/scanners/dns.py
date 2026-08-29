import dns.resolver


def _get_txt_records(domain: str) -> list[str]:
    """Return all TXT records published for a domain."""

    answers = dns.resolver.resolve(
        domain,
        "TXT",
        lifetime=5,
    )

    records = []

    for answer in answers:
        record = b"".join(answer.strings).decode("utf-8")
        records.append(record)

    return records


def check_spf(domain: str) -> dict:
    """
    Check SPF configuration.

    Detects:
    - Missing SPF
    - Valid SPF
    - Multiple SPF records
    - Basic SPF policy information
    """

    try:
        records = _get_txt_records(domain)

        spf_records = [
            record
            for record in records
            if record.lower().startswith("v=spf1")
        ]

        if not spf_records:
            return {
                "check": "spf",
                "present": False,
                "valid": False,
                "multiple": False,
                "records": [],
                "policy": None,
                "error": "No SPF record found",
            }

        if len(spf_records) > 1:
            return {
                "check": "spf",
                "present": True,
                "valid": False,
                "multiple": True,
                "records": spf_records,
                "policy": None,
                "error": "Multiple SPF records found",
            }

        record = spf_records[0]

        policy = None

        if "-all" in record.lower():
            policy = "hardfail"
        elif "~all" in record.lower():
            policy = "softfail"
        elif "?all" in record.lower():
            policy = "neutral"
        elif "+all" in record.lower():
            policy = "pass"

        return {
            "check": "spf",
            "present": True,
            "valid": True,
            "multiple": False,
            "records": spf_records,
            "policy": policy,
            "error": None,
        }

    except dns.resolver.NXDOMAIN:
        return {
            "check": "spf",
            "present": False,
            "valid": False,
            "multiple": False,
            "records": [],
            "policy": None,
            "error": "Domain does not exist",
        }

    except dns.resolver.NoAnswer:
        return {
            "check": "spf",
            "present": False,
            "valid": False,
            "multiple": False,
            "records": [],
            "policy": None,
            "error": "No TXT records found",
        }

    except dns.resolver.LifetimeTimeout:
        return {
            "check": "spf",
            "present": False,
            "valid": False,
            "multiple": False,
            "records": [],
            "policy": None,
            "error": "DNS lookup timed out",
        }

    except Exception as exc:
        return {
            "check": "spf",
            "present": False,
            "valid": False,
            "multiple": False,
            "records": [],
            "policy": None,
            "error": str(exc),
        }


def check_dmarc(domain: str) -> dict:
    """
    Check DMARC configuration.

    Detects:
    - Missing DMARC
    - DMARC policy
    - Basic policy strength
    """

    dmarc_domain = f"_dmarc.{domain}"

    try:
        records = _get_txt_records(dmarc_domain)

        dmarc_records = [
            record
            for record in records
            if record.lower().startswith("v=dmarc1")
        ]

        if not dmarc_records:
            return {
                "check": "dmarc",
                "present": False,
                "valid": False,
                "records": [],
                "policy": None,
                "error": "No DMARC record found",
            }

        if len(dmarc_records) > 1:
            return {
                "check": "dmarc",
                "present": True,
                "valid": False,
                "records": dmarc_records,
                "policy": None,
                "error": "Multiple DMARC records found",
            }

        record = dmarc_records[0]

        policy = None

        parts = [
            part.strip()
            for part in record.split(";")
        ]

        for part in parts:
            if part.lower().startswith("p="):
                policy = part[2:].strip().lower()
                break

        valid_policy = policy in {
            "none",
            "quarantine",
            "reject",
        }

        if not valid_policy:
            return {
                "check": "dmarc",
                "present": True,
                "valid": False,
                "records": dmarc_records,
                "policy": policy,
                "error": "Invalid or missing DMARC policy",
            }

        return {
            "check": "dmarc",
            "present": True,
            "valid": True,
            "records": dmarc_records,
            "policy": policy,
            "error": None,
        }

    except dns.resolver.NXDOMAIN:
        return {
            "check": "dmarc",
            "present": False,
            "valid": False,
            "records": [],
            "policy": None,
            "error": "No DMARC record found",
        }

    except dns.resolver.NoAnswer:
        return {
            "check": "dmarc",
            "present": False,
            "valid": False,
            "records": [],
            "policy": None,
            "error": "No DMARC record found",
        }

    except dns.resolver.LifetimeTimeout:
        return {
            "check": "dmarc",
            "present": False,
            "valid": False,
            "records": [],
            "policy": None,
            "error": "DNS lookup timed out",
        }

    except Exception as exc:
        return {
            "check": "dmarc",
            "present": False,
            "valid": False,
            "records": [],
            "policy": None,
            "error": str(exc),
        }