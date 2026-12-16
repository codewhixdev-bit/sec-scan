def interpret_tls(result: dict) -> dict:
    """Convert raw TLS scanner results into a human-readable finding."""
    evidence = {
        "valid": result.get("valid"),
        "tls_version": result.get("tls_version"),
        "cipher_suite": result.get("cipher_suite"),
        "cipher_bits": result.get("cipher_bits"),
        "issuer": result.get("issuer_org"),
        "common_name": result.get("common_name"),
        "expires_at": result.get("expires_at"),
        "days_remaining": result.get("days_remaining"),
        "san_count": result.get("san_count"),
        "sans": result.get("sans", []),
        "legacy_tls_supported": result.get("legacy_tls_supported", []),
        "pqc_ready": bool(result.get("pqc_ready")),
        "pqc_group": result.get("pqc_group"),
        "error": result.get("error"),
    }

    if not result.get("valid"):
        return {
            "id": "tls",
            "category": "transport",
            "title": "TLS certificate could not be validated",
            "severity": "critical",
            "summary": (
                "SEC//SCAN could not establish a trusted TLS connection to this domain."
            ),
            "why_it_matters": (
                "Invalid, expired, or mismatched TLS certificates trigger browser "
                "security warnings and block visitors from connecting securely."
            ),
            "recommendation": (
                "Verify your certificate chain, intermediate certificates, SAN coverage, "
                "and expiration date."
            ),
            "evidence": evidence,
        }

    legacy = result.get("legacy_tls_supported", [])
    days_remaining = result.get("days_remaining")
    tls_ver = result.get("tls_version") or "Unknown"

    if legacy:
        return {
            "id": "tls",
            "category": "transport",
            "title": f"Deprecated TLS protocols supported ({', '.join(legacy)})",
            "severity": "warning",
            "summary": (
                f"Your certificate is valid (negotiated {tls_ver}), but the server still "
                f"accepts deprecated {', '.join(legacy)} handshakes."
            ),
            "why_it_matters": (
                "TLS 1.0 and TLS 1.1 have known cryptographic weaknesses and are "
                "deprecated by modern browsers and PCI/compliance standards."
            ),
            "recommendation": (
                "Disable TLS 1.0 and TLS 1.1 on your server or CDN and allow only TLS 1.2+."
            ),
            "fix_snippet": {
                "language": "nginx",
                "label": "NGINX MODERN TLS",
                "code": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers off;",
            },
            "evidence": evidence,
        }

    if days_remaining is not None and days_remaining <= 14:
        return {
            "id": "tls",
            "category": "transport",
            "title": "TLS certificate expires soon",
            "severity": "warning",
            "summary": (
                f"Your TLS certificate ({tls_ver}) expires in {days_remaining} days."
            ),
            "why_it_matters": (
                "If a certificate expires before renewal, browsers immediately block "
                "HTTPS traffic with security errors."
            ),
            "recommendation": (
                "Renew the TLS certificate immediately and enable automated ACME/Let's Encrypt renewal."
            ),
            "evidence": evidence,
        }

    pqc_tag = (
        f" · PQC ({result.get('pqc_group')})"
        if result.get("pqc_ready") and result.get("pqc_group")
        else ""
    )

    return {
        "id": "tls",
        "category": "transport",
        "title": f"TLS certificate & protocol are healthy ({tls_ver}{pqc_tag})",
        "severity": "info",
        "summary": (
            f"Valid TLS certificate issued by {result.get('issuer_org') or 'trusted CA'}, "
            f"negotiated {tls_ver} with {days_remaining} days remaining"
            + (
                f", hybrid post-quantum KEM ({result.get('pqc_group')}) supported."
                if result.get("pqc_ready")
                else " (classical key exchange only)."
            )
        ),
        "why_it_matters": (
            "Modern TLS (1.2/1.3) with a trusted certificate protects confidentiality "
            "and prevents downgrade attacks."
        ),
        "recommendation": (
            "Keep automated certificate renewal active and continue disabling TLS 1.0/1.1."
        ),
        "evidence": evidence,
    }
