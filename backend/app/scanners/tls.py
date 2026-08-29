import socket
import ssl
from datetime import datetime, timezone


def check_tls(domain: str) -> dict:
    """
    Check whether the domain has a valid TLS certificate.

    This scanner performs:
    - TLS connection
    - Certificate-chain validation
    - Hostname verification
    - Certificate expiration detection
    """

    result = {
        "check": "tls",
        "valid": False,
        "certificate_subject": None,
        "certificate_issuer": None,
        "expires_at": None,
        "days_remaining": None,
        "hostname_matches": False,
        "error": None,
    }

    try:
        context = ssl.create_default_context()

        with socket.create_connection(
            (domain, 443),
            timeout=10,
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=domain,
            ) as tls_socket:

                certificate = tls_socket.getpeercert()

        # Successful TLS handshake means the certificate chain
        # was trusted and hostname verification succeeded.
        result["valid"] = True
        result["hostname_matches"] = True

        result["certificate_subject"] = certificate.get(
            "subject",
            (),
        )

        result["certificate_issuer"] = certificate.get(
            "issuer",
            (),
        )

        expires_at = certificate.get("notAfter")

        if expires_at:
            expiry = datetime.strptime(
                expires_at,
                "%b %d %H:%M:%S %Y %Z",
            ).replace(tzinfo=timezone.utc)

            result["expires_at"] = expiry.isoformat()

            remaining = expiry - datetime.now(timezone.utc)

            # Use total seconds rather than remaining.days so that
            # the expiration calculation is accurate around partial days.
            remaining_seconds = remaining.total_seconds()

            if remaining_seconds <= 0:
                result["days_remaining"] = 0
            else:
                result["days_remaining"] = int(
                    remaining_seconds // 86400
                )

    except ssl.CertificateError as error:
        result["error"] = (
            f"Certificate hostname mismatch: {error}"
        )

    except ssl.SSLCertVerificationError as error:
        result["error"] = (
            f"Certificate verification failed: {error}"
        )

    except ssl.SSLError as error:
        result["error"] = f"TLS error: {error}"

    except socket.timeout:
        result["error"] = "TLS connection timed out"

    except socket.gaierror as error:
        result["error"] = (
            f"DNS resolution failed: {error}"
        )

    except OSError as error:
        result["error"] = str(error)

    return result