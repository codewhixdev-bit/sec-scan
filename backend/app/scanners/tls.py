import asyncio
import socket
import ssl
from datetime import datetime, timezone


def _probe_legacy_tls(domain: str, target_host: str) -> list[str]:
    """Check whether deprecated TLS 1.0 or TLS 1.1 protocols are still accepted."""
    legacy_supported: list[str] = []
    checks = []

    if hasattr(ssl.TLSVersion, "TLSv1"):
        checks.append(("TLSv1.0", ssl.TLSVersion.TLSv1))
    if hasattr(ssl.TLSVersion, "TLSv1_1"):
        checks.append(("TLSv1.1", ssl.TLSVersion.TLSv1_1))

    for label, version in checks:
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ctx.minimum_version = version
            ctx.maximum_version = version
            with socket.create_connection((target_host, 443), timeout=3) as sock:
                with ctx.wrap_socket(sock, server_hostname=domain):
                    legacy_supported.append(label)
        except Exception:
            continue

    return legacy_supported


def _check_tls_sync(domain: str, resolved_ip: str | None = None) -> dict:
    """
    Check TLS certificate validity, protocol version, cipher suite,
    SANs, expiration, and whether legacy TLS 1.0/1.1 is enabled.
    Connects to `resolved_ip` when supplied to prevent DNS-rebinding TOCTOU.
    """
    result = {
        "check": "tls",
        "valid": False,
        "certificate_subject": None,
        "certificate_issuer": None,
        "issuer_org": None,
        "common_name": None,
        "sans": [],
        "san_count": 0,
        "expires_at": None,
        "days_remaining": None,
        "hostname_matches": False,
        "tls_version": None,
        "cipher_suite": None,
        "cipher_bits": None,
        "legacy_tls_supported": [],
        "error": None,
    }

    target_host = resolved_ip or domain

    try:
        context = ssl.create_default_context()

        with socket.create_connection((target_host, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls_socket:
                certificate = tls_socket.getpeercert()
                result["tls_version"] = tls_socket.version()
                cipher = tls_socket.cipher()
                if cipher:
                    result["cipher_suite"] = cipher[0]
                    result["cipher_bits"] = cipher[2]

        result["valid"] = True
        result["hostname_matches"] = True

        subject = certificate.get("subject", ())
        issuer = certificate.get("issuer", ())
        result["certificate_subject"] = subject
        result["certificate_issuer"] = issuer

        for rdn in subject:
            for key, val in rdn:
                if key == "commonName":
                    result["common_name"] = val

        for rdn in issuer:
            for key, val in rdn:
                if key in ("organizationName", "commonName") and not result["issuer_org"]:
                    result["issuer_org"] = val

        sans = [val for typ, val in certificate.get("subjectAltName", ()) if typ == "DNS"]
        result["san_count"] = len(sans)
        result["sans"] = sans[:15]

        expires_at = certificate.get("notAfter")
        if expires_at:
            expiry = datetime.strptime(
                expires_at,
                "%b %d %H:%M:%S %Y %Z",
            ).replace(tzinfo=timezone.utc)

            result["expires_at"] = expiry.isoformat()
            remaining_seconds = (expiry - datetime.now(timezone.utc)).total_seconds()
            result["days_remaining"] = (
                0 if remaining_seconds <= 0 else int(remaining_seconds // 86400)
            )

        result["legacy_tls_supported"] = _probe_legacy_tls(domain, target_host)

    except ssl.CertificateError as error:
        result["error"] = f"Certificate hostname mismatch: {error}"
    except ssl.SSLCertVerificationError as error:
        result["error"] = f"Certificate verification failed: {error}"
    except ssl.SSLError as error:
        result["error"] = f"TLS error: {error}"
    except socket.timeout:
        result["error"] = "TLS connection timed out"
    except socket.gaierror as error:
        result["error"] = f"DNS resolution failed: {error}"
    except OSError as error:
        result["error"] = str(error)

    return result


async def check_tls(domain: str, resolved_ip: str | None = None) -> dict:
    return await asyncio.to_thread(_check_tls_sync, domain, resolved_ip)
