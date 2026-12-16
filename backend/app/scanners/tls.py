import asyncio
import os
import socket
import ssl
import struct
from datetime import datetime, timezone

PQC_NAMED_GROUPS: dict[int, str] = {
    0x11EC: "X25519MLKEM768",
    0x6399: "X25519Kyber768Draft00",
}

CLASSICAL_NAMED_GROUPS: dict[int, str] = {
    0x001D: "x25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
}


def build_pqc_client_hello(server_name: str) -> bytes:
    """
    Build a minimal TLS 1.3 ClientHello offering X25519MLKEM768 (0x11EC) and
    X25519Kyber768Draft00 (0x6399) alongside X25519 (0x001D) to detect PQC KEM support.
    """
    sni_bytes = server_name.encode("ascii", errors="ignore")
    ext_sni = struct.pack("!HHB", 0x0000, len(sni_bytes) + 5, 0) + struct.pack("!H", len(sni_bytes)) + sni_bytes
    ext_sni = struct.pack("!HH", 0x0000, len(sni_bytes) + 5) + struct.pack("!HBH", len(sni_bytes) + 3, 0, len(sni_bytes)) + sni_bytes

    groups = struct.pack("!HHH", 0x11EC, 0x6399, 0x001D)
    ext_groups = struct.pack("!HHH", 0x000A, len(groups) + 2, len(groups)) + groups

    # Supported versions: TLS 1.3 (0x0304)
    ext_versions = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)

    # Signature algorithms (ecdsa_secp256r1_sha256, rsa_pss_rsae_sha256, rsa_pkcs1_sha256)
    sig_algs = struct.pack("!HHH", 0x0403, 0x0804, 0x0401)
    ext_sigs = struct.pack("!HHH", 0x000D, len(sig_algs) + 2, len(sig_algs)) + sig_algs

    # KeyShare: offer x25519 (0x001d) 32-byte share so PQC servers reply with HelloRetryRequest for 0x11EC/0x6399
    dummy_pub = os.urandom(32)
    ks_entry = struct.pack("!HH", 0x001D, len(dummy_pub)) + dummy_pub
    ext_key_share = struct.pack("!HHH", 0x0033, len(ks_entry) + 2, len(ks_entry)) + ks_entry

    extensions = ext_sni + ext_groups + ext_versions + ext_sigs + ext_key_share

    ciphers = struct.pack("!HHH", 0x1301, 0x1302, 0x1303)
    client_random = os.urandom(32)
    body = (
        struct.pack("!H", 0x0303)
        + client_random
        + b"\x00"  # session_id len
        + struct.pack("!H", len(ciphers))
        + ciphers
        + b"\x01\x00"  # compression methods
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 0x16, 0x0301, len(handshake)) + handshake


def parse_server_hello_key_share_group(data: bytes) -> int | None:
    """
    Parse a TLS ServerHello or HelloRetryRequest record and return the selected
    key_share named group ID (e.g., 0x11EC for X25519MLKEM768), if present.
    """
    if len(data) < 44 or data[0] != 0x16:
        return None
    # Handshake header starts at offset 5; type 0x02 = ServerHello (or HRR)
    if data[5] != 0x02:
        return None

    try:
        # 5 (record) + 4 (handshake hdr) + 2 (legacy_version) + 32 (random) = 43
        pos = 43
        sid_len = data[pos]
        pos += 1 + sid_len
        pos += 2  # cipher_suite
        pos += 1  # compression_method
        if pos + 2 > len(data):
            return None
        ext_total_len = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
        end = min(len(data), pos + ext_total_len)

        while pos + 4 <= end:
            ext_type, ext_len = struct.unpack("!HH", data[pos : pos + 4])
            pos += 4
            if pos + ext_len > end:
                break
            if ext_type == 0x0033 and ext_len >= 2:
                return struct.unpack("!H", data[pos : pos + 2])[0]
            pos += ext_len
    except Exception:
        return None
    return None


def _probe_pqc_key_exchange(domain: str, target_host: str) -> tuple[bool, str | None]:
    """Probe whether port 443 negotiates a hybrid Post-Quantum TLS 1.3 KEM group."""
    try:
        hello = build_pqc_client_hello(domain)
        with socket.create_connection((target_host, 443), timeout=2.5) as sock:
            sock.settimeout(2.5)
            sock.sendall(hello)
            resp = sock.recv(4096)
        group_id = parse_server_hello_key_share_group(resp)
        if group_id in PQC_NAMED_GROUPS:
            return True, PQC_NAMED_GROUPS[group_id]
        if group_id in CLASSICAL_NAMED_GROUPS:
            return False, CLASSICAL_NAMED_GROUPS[group_id]
    except Exception:
        pass
    return False, None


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
    Check TLS certificate validity, protocol version, cipher suite, PQC readiness,
    SANs, expiration, and whether legacy TLS 1.0/1.1 is enabled.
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
        "pqc_ready": False,
        "pqc_group": None,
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
        if result["tls_version"] == "TLSv1.3":
            pqc_ready, group_name = _probe_pqc_key_exchange(domain, target_host)
            result["pqc_ready"] = pqc_ready
            result["pqc_group"] = group_name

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
