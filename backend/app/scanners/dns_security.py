import asyncio

import dns.asyncresolver
import dns.resolver
import httpx

from app.core.security import SSRFBlockedError
from app.scanners.http_client import safe_fetch

CLOUD_TAKEOVER_SIGNATURES: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = [
    (
        "GitHub Pages",
        (".github.io",),
        ("there isn't a github pages site here",),
    ),
    (
        "Heroku",
        (".herokuapp.com", ".herokudns.com"),
        ("no such app", "herokucdn.com/error-pages/no-such-app.html"),
    ),
    (
        "AWS S3",
        (".s3.amazonaws.com", ".s3-website"),
        ("nosuchbucket", "the specified bucket does not exist"),
    ),
    (
        "Vercel",
        (".vercel.app", "cname.vercel-dns.com"),
        ("the deployment could not be found on vercel", "deployment_not_found"),
    ),
    (
        "Netlify",
        (".netlify.app", ".netlify.com"),
        ("not found - request id",),
    ),
    (
        "Shopify",
        (".myshopify.com",),
        ("sorry, this shop is currently unavailable.",),
    ),
]


def match_cloud_provider(cname_target: str) -> str | None:
    target = cname_target.strip().lower().rstrip(".")
    for provider, suffixes, _ in CLOUD_TAKEOVER_SIGNATURES:
        if any(target == s.lstrip(".") or target.endswith(s) for s in suffixes):
            return provider
    return None


def match_takeover_fingerprint(
    cname_target: str, status_code: int, body_text: str
) -> dict | None:
    target = cname_target.strip().lower().rstrip(".")
    body_low = (body_text or "").lower()
    for provider, suffixes, fingerprints in CLOUD_TAKEOVER_SIGNATURES:
        if any(target == s.lstrip(".") or target.endswith(s) for s in suffixes):
            for fp in fingerprints:
                if fp in body_low:
                    return {
                        "provider": provider,
                        "fingerprint": fp,
                        "status_code": status_code,
                    }
    return None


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
        return {"check": "dnssec", "enabled": False, "records": [], "error": str(exc)}


def parse_caa_records(records: list[str]) -> dict:
    """Parse CAA records into structured issue, issuewild, and iodef lists."""
    issue: list[str] = []
    issuewild: list[str] = []
    iodef: list[str] = []

    for rec in records:
        parts = rec.split(None, 2)
        if len(parts) != 3:
            continue
        tag = parts[1].strip().lower()
        val = parts[2].strip().strip('"').strip()
        if not val:
            continue
        if tag == "issue":
            issue.append(val)
        elif tag == "issuewild":
            issuewild.append(val)
        elif tag == "iodef":
            iodef.append(val)

    return {
        "issuers": sorted(set(issue + issuewild)),
        "issue": sorted(set(issue)),
        "issuewild": sorted(set(issuewild)),
        "iodef": sorted(set(iodef)),
    }


def _extract_ns_provider(ns_host: str) -> str:
    parts = ns_host.strip(".").lower().split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return ns_host.strip(".").lower()


def analyze_ns_redundancy(
    nameservers: list[str],
    ns_ips: dict[str, list[str]] | None = None,
) -> dict:
    """Evaluate authoritative nameserver count, provider hints, and /24 subnet diversity."""
    clean_ns = sorted({ns.strip().rstrip(".").lower() for ns in nameservers if ns and ns.strip()})
    ips_map = ns_ips or {}
    providers = sorted({_extract_ns_provider(ns) for ns in clean_ns})

    subnets_24: set[str] = set()
    for ns in clean_ns:
        for ip in ips_map.get(ns, []):
            parts = ip.strip().split(".")
            if len(parts) == 4:
                subnets_24.add(".".join(parts[:3]) + ".0/24")

    sorted_subnets = sorted(subnets_24)
    ns_count = len(clean_ns)
    has_multiple_ns = ns_count >= 2
    single_subnet_warning = has_multiple_ns and len(sorted_subnets) == 1
    has_diversity = has_multiple_ns and (
        len(sorted_subnets) >= 2 if sorted_subnets else len(providers) >= 1
    )

    return {
        "check": "ns_redundancy",
        "nameservers": clean_ns,
        "ns_count": ns_count,
        "providers": providers,
        "ns_ips": ips_map,
        "subnets_24": sorted_subnets,
        "has_multiple_ns": has_multiple_ns,
        "single_subnet_warning": single_subnet_warning,
        "has_subnet_diversity": has_diversity,
        "error": None,
    }


async def check_ns_redundancy(
    domain: str,
    nameservers: list[str] | None = None,
) -> dict:
    """Resolve NS records and their IPv4 /24 subnets to audit DNS resilience."""
    resolver = dns.asyncresolver.Resolver()
    ns_list = list(nameservers or [])

    if not ns_list:
        candidates = [domain]
        parts = domain.split(".")
        if len(parts) > 2:
            candidates.append(".".join(parts[-2:]))
        for host in candidates:
            try:
                answers = await resolver.resolve(host, "NS", lifetime=4)
                ns_list = sorted({ans.to_text().rstrip(".").lower() for ans in answers})
                if ns_list:
                    break
            except Exception:
                continue

    async def _resolve_ns_ipv4(ns_host: str) -> tuple[str, list[str]]:
        try:
            ans = await resolver.resolve(ns_host, "A", lifetime=4)
            return ns_host, sorted({a.address for a in ans})
        except Exception:
            return ns_host, []

    if ns_list:
        ip_pairs = await asyncio.gather(*[_resolve_ns_ipv4(ns) for ns in ns_list])
        ns_ips = {ns: ips for ns, ips in ip_pairs}
    else:
        ns_ips = {}

    return analyze_ns_redundancy(ns_list, ns_ips)


async def check_caa(domain: str) -> dict:
    """Check CAA records specifying allowed Certificate Authorities and iodef contacts."""
    resolver = dns.asyncresolver.Resolver()
    try:
        answers = await resolver.resolve(domain, "CAA", lifetime=5)
        records = [answer.to_text() for answer in answers]
        parsed = parse_caa_records(records)
        return {
            "check": "caa",
            "present": len(records) > 0,
            "records": records,
            "issuers": parsed["issuers"],
            "issue": parsed["issue"],
            "issuewild": parsed["issuewild"],
            "iodef": parsed["iodef"],
            "has_iodef": len(parsed["iodef"]) > 0,
            "error": None,
        }
    except dns.resolver.NoAnswer:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "issuers": [],
            "issue": [],
            "issuewild": [],
            "iodef": [],
            "has_iodef": False,
            "error": None,
        }
    except dns.resolver.NXDOMAIN:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "issuers": [],
            "issue": [],
            "issuewild": [],
            "iodef": [],
            "has_iodef": False,
            "error": "Domain does not exist",
        }
    except dns.resolver.LifetimeTimeout:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "issuers": [],
            "issue": [],
            "issuewild": [],
            "iodef": [],
            "has_iodef": False,
            "error": "DNS lookup timed out",
        }
    except Exception as exc:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "issuers": [],
            "issue": [],
            "issuewild": [],
            "iodef": [],
            "has_iodef": False,
            "error": str(exc),
        }


async def check_subdomain_takeover(
    domain: str,
    client: httpx.AsyncClient | None = None,
) -> dict:
    """
    Check CNAME records on {domain} and www.{domain} for dangling cloud targets
    (GitHub Pages, Heroku, S3, Vercel, Netlify, Shopify).
    """
    hosts = [domain]
    if not domain.startswith("www."):
        hosts.append(f"www.{domain}")

    resolver = dns.asyncresolver.Resolver()

    async def _resolve_cname(host: str) -> tuple[str, str | None]:
        try:
            answers = await resolver.resolve(host, "CNAME", lifetime=4)
            for ans in answers:
                return host, ans.target.to_text().rstrip(".").lower()
        except Exception:
            return host, None
        return host, None

    cname_pairs = await asyncio.gather(*[_resolve_cname(h) for h in hosts])
    cnames: dict[str, str] = {h: c for h, c in cname_pairs if c}

    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=5.0)

    cloud_targets: list[dict] = []
    vulnerable: list[dict] = []

    try:
        for host, cname in cnames.items():
            provider = match_cloud_provider(cname)
            if not provider:
                continue

            entry = {"host": host, "cname": cname, "provider": provider}
            cloud_targets.append(entry)

            resp = None
            for scheme in ("https", "http"):
                try:
                    resp = await safe_fetch(
                        f"{scheme}://{host}",
                        client,
                        max_redirects=2,
                        max_body_bytes=64 * 1024,
                    )
                    break
                except (httpx.RequestError, SSRFBlockedError, ValueError):
                    continue

            if resp is not None:
                matched = match_takeover_fingerprint(
                    cname, resp.status_code, resp.body_text
                )
                if matched:
                    vulnerable.append({**entry, **matched})
    finally:
        if owns_client:
            await client.aclose()

    return {
        "check": "subdomain_takeover",
        "hosts_checked": hosts,
        "cnames": cnames,
        "cloud_targets": cloud_targets,
        "vulnerable": vulnerable,
    }
