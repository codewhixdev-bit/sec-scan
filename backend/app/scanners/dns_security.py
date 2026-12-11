import dns.asyncresolver
import dns.resolver


async def check_dnssec(domain: str) -> dict:
    """Check whether the domain has DNSSEC DS delegation records."""
    resolver = dns.asyncresolver.Resolver()
    try:
        answers = await resolver.resolve(domain, "DS", lifetime=5)
        records = [answer.to_text() for answer in answers]
        return {
            "check": "dnssec",
            "enabled": len(records) > 0,
            "records": records,
            "error": None,
        }
    except dns.resolver.NoAnswer:
        return {"check": "dnssec", "enabled": False, "records": [], "error": None}
    except dns.resolver.NXDOMAIN:
        return {"check": "dnssec", "enabled": False, "records": [], "error": "Domain does not exist"}
    except dns.resolver.LifetimeTimeout:
        return {"check": "dnssec", "enabled": False, "records": [], "error": "DNS lookup timed out"}
    except Exception as exc:
        return {"check": "dnssec", "enabled": False, "records": [], "error": str(exc)}


async def check_caa(domain: str) -> dict:
    """Check CAA records specifying allowed Certificate Authorities."""
    resolver = dns.asyncresolver.Resolver()
    try:
        answers = await resolver.resolve(domain, "CAA", lifetime=5)
        records = [answer.to_text() for answer in answers]
        issuers = []
        for rec in records:
            parts = rec.split(None, 2)
            if len(parts) == 3 and parts[1].lower() in ("issue", "issuewild"):
                issuers.append(parts[2].strip('"'))
        return {
            "check": "caa",
            "present": len(records) > 0,
            "records": records,
            "issuers": sorted(set(issuers)),
            "error": None,
        }
    except dns.resolver.NoAnswer:
        return {"check": "caa", "present": False, "records": [], "issuers": [], "error": None}
    except dns.resolver.NXDOMAIN:
        return {"check": "caa", "present": False, "records": [], "issuers": [], "error": "Domain does not exist"}
    except dns.resolver.LifetimeTimeout:
        return {"check": "caa", "present": False, "records": [], "issuers": [], "error": "DNS lookup timed out"}
    except Exception as exc:
        return {"check": "caa", "present": False, "records": [], "issuers": [], "error": str(exc)}
