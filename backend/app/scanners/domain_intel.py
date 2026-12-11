from datetime import datetime, timezone

import dns.asyncresolver
import httpx

from app.core.security import DomainResolution


async def _get_nameservers(domain: str) -> list[str]:
    resolver = dns.asyncresolver.Resolver()
    try:
        answers = await resolver.resolve(domain, "NS", lifetime=4)
        return sorted([ans.to_text().rstrip(".") for ans in answers])
    except Exception:
        return []


def _extract_registrable_domain(domain: str) -> str:
    """Best-effort apex domain extraction for RDAP lookup."""
    parts = domain.split(".")
    if len(parts) <= 2:
        return domain
    # Handle common two-label public suffixes like .co.uk, .com.au
    if len(parts[-1]) == 2 and parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac"):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


async def _fetch_rdap(domain: str, client: httpx.AsyncClient) -> dict:
    apex = _extract_registrable_domain(domain)
    info = {
        "registrar": None,
        "created_at": None,
        "expires_at": None,
        "days_until_expiry": None,
    }
    try:
        resp = await client.get(f"https://rdap.org/domain/{apex}", follow_redirects=True, timeout=5.0)
        if resp.status_code != 200:
            return info
        data = resp.json()

        for event in data.get("events", []):
            action = event.get("eventAction", "").lower()
            date_str = event.get("eventDate")
            if not date_str:
                continue
            if action == "registration":
                info["created_at"] = date_str
            elif action == "expiration":
                info["expires_at"] = date_str
                try:
                    exp_dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    secs = (exp_dt - datetime.now(timezone.utc)).total_seconds()
                    info["days_until_expiry"] = 0 if secs <= 0 else int(secs // 86400)
                except ValueError:
                    pass

        for entity in data.get("entities", []):
            if "registrar" in [r.lower() for r in entity.get("roles", [])]:
                vcard = entity.get("vcardArray", [])
                if len(vcard) == 2 and isinstance(vcard[1], list):
                    for prop in vcard[1]:
                        if len(prop) >= 4 and prop[0] == "fn":
                            info["registrar"] = str(prop[3])
                            break
                if info["registrar"]:
                    break
    except Exception:
        pass
    return info


async def check_domain_intel(
    domain: str,
    resolution: DomainResolution | None,
    client: httpx.AsyncClient | None = None,
) -> dict:
    """Gather passive network & registration intelligence (IPs, NS, RDAP)."""
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=5.0)

    try:
        nameservers = await _get_nameservers(domain)
        rdap = await _fetch_rdap(domain, client)

        return {
            "check": "domain_intel",
            "ipv4": resolution.ipv4 if resolution else [],
            "ipv6": resolution.ipv6 if resolution else [],
            "nameservers": nameservers,
            "registrar": rdap["registrar"],
            "created_at": rdap["created_at"],
            "expires_at": rdap["expires_at"],
            "days_until_expiry": rdap["days_until_expiry"],
        }
    finally:
        if owns_client:
            await client.aclose()
