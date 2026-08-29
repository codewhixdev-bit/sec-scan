import dns.resolver


def check_dnssec(domain: str) -> dict:
    """
    Check whether the domain appears to use DNSSEC.

    This checks for a DS record. A DS record at the parent zone
    indicates that DNSSEC delegation is configured.
    """

    try:
        answers = dns.resolver.resolve(
            domain,
            "DS",
            lifetime=5,
        )

        records = [
            answer.to_text()
            for answer in answers
        ]

        return {
            "check": "dnssec",
            "enabled": len(records) > 0,
            "records": records,
            "error": None,
        }

    except dns.resolver.NoAnswer:
        return {
            "check": "dnssec",
            "enabled": False,
            "records": [],
            "error": None,
        }

    except dns.resolver.NXDOMAIN:
        return {
            "check": "dnssec",
            "enabled": False,
            "records": [],
            "error": "Domain does not exist",
        }

    except dns.resolver.LifetimeTimeout:
        return {
            "check": "dnssec",
            "enabled": False,
            "records": [],
            "error": "DNS lookup timed out",
        }

    except Exception as exc:
        return {
            "check": "dnssec",
            "enabled": False,
            "records": [],
            "error": str(exc),
        }


def check_caa(domain: str) -> dict:
    """
    Check for CAA DNS records.

    CAA records allow a domain owner to specify which
    certificate authorities may issue TLS certificates.
    """

    try:
        answers = dns.resolver.resolve(
            domain,
            "CAA",
            lifetime=5,
        )

        records = [
            answer.to_text()
            for answer in answers
        ]

        return {
            "check": "caa",
            "present": len(records) > 0,
            "records": records,
            "error": None,
        }

    except dns.resolver.NoAnswer:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "error": None,
        }

    except dns.resolver.NXDOMAIN:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "error": "Domain does not exist",
        }

    except dns.resolver.LifetimeTimeout:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "error": "DNS lookup timed out",
        }

    except Exception as exc:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "error": str(exc),
        }