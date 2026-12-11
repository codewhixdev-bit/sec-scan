import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass

from fastapi import Request

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
}

BLOCKED_TLDS = (".local", ".internal", ".localhost", ".arpa", ".home", ".lan")

BLOCKED_SUFFIXES = (
    ".gov",
    ".mil",
    ".onion",
    ".local",
    ".internal",
    "codewhix.lol",
    "onrender.com",
)


class SSRFBlockedError(ValueError):
    """Raised when a domain or resolved IP targets an internal/unsafe/blocked network."""


@dataclass
class DomainResolution:
    domain: str
    ipv4: list[str]
    ipv6: list[str]

    @property
    def all_ips(self) -> list[str]:
        return self.ipv4 + self.ipv6


def _parse_valid_ip(raw: str) -> str | None:
    cleaned = raw.strip().split("%")[0]
    if not cleaned:
        return None
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def get_client_ip(request: Request) -> str:
    """
    Extract the trusted client IP safely behind Cloudflare / Render reverse proxies:
    1. Prefer CF-Connecting-IP when present and valid.
    2. Otherwise scan X-Forwarded-For from right to left to avoid client-spoofed left entries,
       skipping private/internal proxy hops if a public client IP exists further left.
    3. Fall back to request.client.host.
    """
    cf_ip = request.headers.get("cf-connecting-ip")
    if cf_ip:
        parsed = _parse_valid_ip(cf_ip)
        if parsed:
            return parsed

    xff = request.headers.get("x-forwarded-for")
    if xff:
        candidates = [_parse_valid_ip(part) for part in xff.split(",")]
        valid_ips = [ip for ip in candidates if ip is not None]
        if valid_ips:
            # Walk right-to-left: pick the rightmost non-private/global IP (real client
            # before internal proxy hops, ignoring any spoofed entries on the far left).
            for ip_str in reversed(valid_ips):
                if is_public_ip(ip_str):
                    return ip_str
            return valid_ips[-1]

    if request.client and request.client.host:
        parsed_client = _parse_valid_ip(request.client.host)
        if parsed_client:
            return parsed_client
        return request.client.host

    return "unknown"


def validate_domain_syntax(raw_domain: str) -> str:
    """Normalize and validate domain syntax without network calls."""
    value = raw_domain.strip().lower().rstrip(".")

    if not value:
        raise ValueError("Domain cannot be empty")

    if "://" in value:
        raise ValueError("Enter a domain, not a URL")

    if "/" in value or "?" in value or "#" in value or "@" in value:
        raise ValueError("Domain cannot contain a path, query, or userinfo")

    if ":" in value:
        raise ValueError("Domain cannot contain a port")

    if not DOMAIN_PATTERN.match(value):
        raise ValueError("Invalid domain name")

    return value


def check_blocked_domain(domain: str) -> None:
    """
    Enforce the domain denylist (.gov, .mil, .onion, .local, .internal,
    codewhix.lol, onrender.com, and localhost). Raises SSRFBlockedError (HTTP 400).
    """
    normalized = domain.strip().lower().rstrip(".")

    if normalized in BLOCKED_HOSTNAMES or any(
        normalized.endswith(tld) for tld in BLOCKED_TLDS
    ):
        raise SSRFBlockedError(f"Blocked internal or reserved domain: {normalized}")

    for suffix in BLOCKED_SUFFIXES:
        if suffix.startswith("."):
            if normalized.endswith(suffix):
                raise SSRFBlockedError(
                    f"Scanning targets ending in '{suffix}' is not permitted"
                )
        else:
            if normalized == suffix or normalized.endswith(f".{suffix}"):
                raise SSRFBlockedError(
                    f"Scanning targets under '{suffix}' is not permitted"
                )


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ip_str is a globally routable public IP address."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return is_public_ip(str(addr.ipv4_mapped))

    return addr.is_global


def resolve_and_validate_host_sync(hostname: str) -> DomainResolution:
    """
    Check domain denylist, resolve a hostname via DNS, and verify every returned IP is public.
    Raises SSRFBlockedError if blocked or if any resolved IP is non-public.
    """
    normalized = hostname.strip().lower().rstrip(".")

    try:
        ipaddress.ip_address(normalized)
        raise SSRFBlockedError(
            "Direct IP addresses are not permitted; enter a domain name"
        )
    except ValueError:
        pass

    check_blocked_domain(normalized)

    try:
        infos = socket.getaddrinfo(normalized, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve domain '{normalized}': {exc}") from exc

    ipv4: list[str] = []
    ipv6: list[str] = []

    for info in infos:
        ip_clean = info[4][0].split("%")[0]
        if not is_public_ip(ip_clean):
            raise SSRFBlockedError(
                f"Target '{normalized}' resolved to a non-public IP address and was blocked"
            )
        addr = ipaddress.ip_address(ip_clean)
        if isinstance(addr, ipaddress.IPv4Address) and ip_clean not in ipv4:
            ipv4.append(ip_clean)
        elif isinstance(addr, ipaddress.IPv6Address) and ip_clean not in ipv6:
            ipv6.append(ip_clean)

    if not ipv4 and not ipv6:
        raise ValueError(f"No IP addresses resolved for '{normalized}'")

    return DomainResolution(domain=normalized, ipv4=ipv4, ipv6=ipv6)


async def resolve_and_validate_host(hostname: str) -> DomainResolution:
    """Async wrapper for DNS resolution and SSRF IP validation."""
    return await asyncio.to_thread(resolve_and_validate_host_sync, hostname)
