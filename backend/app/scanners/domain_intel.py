import re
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
    """Best-effort apex domain extraction for RDAP and CT log lookup."""
    parts = domain.split(".")
    if len(parts) <= 2:
        return domain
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
        resp = await client.get(
            f"https://rdap.org/domain/{apex}", follow_redirects=True, timeout=5.0
        )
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


def parse_ct_log_entries(entries: list[dict], domain: str) -> dict:
    """Deduplicate subdomains, wildcards, and Certificate Authorities from crt.sh JSON."""
    subdomains: set[str] = set()
    wildcards: set[str] = set()
    issuers: set[str] = set()

    for entry in entries:
        if not isinstance(entry, dict):
            continue

        raw_names = str(entry.get("name_value") or "")
        for name in raw_names.splitlines():
            clean = name.strip().lower().rstrip(".")
            if not clean:
                continue
            if clean.startswith("*."):
                wildcards.add(clean)
            elif clean == domain or clean.endswith(f".{domain}"):
                subdomains.add(clean)

        issuer_raw = str(entry.get("issuer_name") or "")
        org_match = re.search(r"(?:^|,\s*)O=([^,]+)", issuer_raw)
        cn_match = re.search(r"(?:^|,\s*)CN=([^,]+)", issuer_raw)
        ca_name = (
            org_match.group(1).strip().strip('"')
            if org_match
            else (cn_match.group(1).strip().strip('"') if cn_match else "")
        )
        if ca_name:
            issuers.add(ca_name)

    return {
        "subdomains": sorted(subdomains)[:15],
        "wildcards": sorted(wildcards)[:10],
        "issuers": sorted(issuers),
        "total_certs_observed": len(entries),
    }


async def check_ct_logs(
    domain: str,
    client: httpx.AsyncClient | None = None,
) -> dict:
    """
    Query crt.sh Certificate Transparency logs with a strict 3.0s timeout
    and graceful fallback on errors/timeouts.
    """
    apex = _extract_registrable_domain(domain)
    result = {
        "check": "ct_logs",
        "available": False,
        "queried_domain": apex,
        "subdomains": [],
        "wildcards": [],
        "issuers": [],
        "total_certs_observed": 0,
        "error": None,
    }

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=3.0)

    try:
        resp = await client.get(
            f"https://crt.sh/?q=%.{apex}&output=json",
            follow_redirects=True,
            timeout=3.0,
        )
        if resp.status_code != 200:
            result["error"] = f"crt.sh returned HTTP {resp.status_code}"
            return result

        data = resp.json()
        if not isinstance(data, list):
            result["error"] = "Unexpected CT log response format"
            return result

        parsed = parse_ct_log_entries(data, apex)
        result["available"] = True
        result.update(parsed)
    except Exception as exc:
        result["error"] = f"CT log lookup skipped: {exc}"
    finally:
        if owns_client:
            await client.aclose()

    return result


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


def reverse_ipv4(ip_str: str) -> str | None:
    parts = ip_str.strip().split(".")
    if len(parts) != 4:
        return None
    return ".".join(reversed(parts))


def parse_cymru_origin_txt(txt: str) -> dict | None:
    """Parse '{ASN} | {BGP Prefix} | {CC} | {Registry} | {Allocated}' from Cymru origin TXT."""
    fields = [f.strip() for f in txt.split("|")]
    if len(fields) < 3 or not fields[0]:
        return None
    asn = fields[0].split()[0].lstrip("ASas")
    if not asn.isdigit():
        return None
    return {
        "asn": asn,
        "bgp_prefix": fields[1] if len(fields) > 1 else None,
        "country_code": fields[2] if len(fields) > 2 else None,
        "registry": fields[3] if len(fields) > 3 else None,
        "allocated": fields[4] if len(fields) > 4 else None,
    }


def parse_cymru_asn_txt(txt: str) -> str | None:
    """Parse hosting organization name from '{ASN} | {CC} | {Registry} | {Date} | {AS Name}'."""
    fields = [f.strip() for f in txt.split("|")]
    if len(fields) >= 5 and fields[4]:
        return fields[4]
    return None


async def check_asn_info(resolution: DomainResolution | None) -> dict:
    """
    Passive DNS TXT lookup against Team Cymru ({rev_ip}.origin.asn.cymru.com
    and AS{asn}.asn.cymru.com) to resolve ASN, BGP prefix, country, and hosting org.
    """
    result = {
        "check": "asn_intel",
        "available": False,
        "ip": None,
        "asn": None,
        "bgp_prefix": None,
        "country_code": None,
        "registry": None,
        "org_name": None,
        "error": None,
    }

    if not resolution or not resolution.ipv4:
        result["error"] = "No IPv4 address available for ASN lookup"
        return result

    target_ip = resolution.ipv4[0]
    rev = reverse_ipv4(target_ip)
    if not rev:
        result["error"] = f"Invalid IPv4 format: {target_ip}"
        return result

    result["ip"] = target_ip
    resolver = dns.asyncresolver.Resolver()

    try:
        origin_ans = await resolver.resolve(f"{rev}.origin.asn.cymru.com", "TXT", lifetime=4)
        origin_txt = ""
        for ans in origin_ans:
            origin_txt = b"".join(ans.strings).decode("utf-8", errors="replace")
            break

        parsed_origin = parse_cymru_origin_txt(origin_txt)
        if not parsed_origin:
            result["error"] = "Could not parse Cymru origin TXT response"
            return result

        result["available"] = True
        result["asn"] = parsed_origin["asn"]
        result["bgp_prefix"] = parsed_origin["bgp_prefix"]
        result["country_code"] = parsed_origin["country_code"]
        result["registry"] = parsed_origin["registry"]

        try:
            asn_ans = await resolver.resolve(
                f"AS{parsed_origin['asn']}.asn.cymru.com", "TXT", lifetime=4
            )
            for ans in asn_ans:
                asn_txt = b"".join(ans.strings).decode("utf-8", errors="replace")
                org = parse_cymru_asn_txt(asn_txt)
                if org:
                    result["org_name"] = org
                break
        except Exception:
            pass
    except Exception as exc:
        result["error"] = f"ASN lookup failed: {exc}"

    return result
