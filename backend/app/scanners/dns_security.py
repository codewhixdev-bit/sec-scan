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
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "issuers": [],
            "error": None,
        }
    except dns.resolver.NXDOMAIN:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "issuers": [],
            "error": "Domain does not exist",
        }
    except dns.resolver.LifetimeTimeout:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "issuers": [],
            "error": "DNS lookup timed out",
        }
    except Exception as exc:
        return {
            "check": "caa",
            "present": False,
            "records": [],
            "issuers": [],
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
