import asyncio
import ipaddress
import re
import socket
from dataclasses import dataclass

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


class SSRFBlockedError(ValueError):
    """Raised when a domain or resolved IP targets an internal/unsafe network."""


@dataclass
class DomainResolution:
    domain: str
    ipv4: list[str]
    ipv6: list[str]

    @property
    def all_ips(self) -> list[str]:
        return self.ipv4 + self.ipv6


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

    if value in BLOCKED_HOSTNAMES or any(value.endswith(tld) for tld in BLOCKED_TLDS):
        raise ValueError("Internal or reserved domain names are not allowed")

    if not DOMAIN_PATTERN.match(value):
        raise ValueError("Invalid domain name")

    return value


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

    # Extra explicit check for IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return is_public_ip(str(addr.ipv4_mapped))

    return addr.is_global


def resolve_and_validate_host_sync(hostname: str) -> DomainResolution:
    """
    Resolve a hostname via system DNS and verify every returned IP is public.
    Raises SSRFBlockedError if any resolved IP is private/internal/unsafe.
    """
    normalized = hostname.strip().lower().rstrip(".")

    # Reject raw IP literals directly
    try:
        ipaddress.ip_address(normalized)
        raise SSRFBlockedError("Direct IP addresses are not permitted; enter a domain name")
    except ValueError:
        pass

    if normalized in BLOCKED_HOSTNAMES or any(
        normalized.endswith(tld) for tld in BLOCKED_TLDS
    ):
        raise SSRFBlockedError(f"Blocked internal hostname: {normalized}")

    try:
        infos = socket.getaddrinfo(normalized, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve domain '{normalized}': {exc}") from exc

    ipv4: list[str] = []
    ipv6: list[str] = []

    for info in infos:
        ip_str = info[4][0]
        # Strip IPv6 zone IDs if any
        ip_clean = ip_str.split("%")[0]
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
