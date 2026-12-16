def interpret_supply_chain(result: dict) -> dict:
    """Convert third-party supply-chain blast radius data into a finding."""
    trust_score = result.get("trust_score", 100)
    vendor_count = result.get("vendor_count", 0)
    missing_sri = result.get("missing_sri_total", 0)

    if vendor_count == 0:
        return {
            "id": "supply_chain",
            "category": "exposure",
            "title": "Zero external third-party script/frame dependencies detected",
            "severity": "info",
            "status": "SECURE",
            "summary": "Third-Party Trust Score: 100/100. No external script, stylesheet, iframe, or CSP origins found.",
            "why_it_matters": "Minimizing external origins reduces supply-chain compromise and client-side data exfiltration risk.",
            "recommendation": "Continue self-hosting static assets or pinning integrity hashes for external CDNs.",
            "remediation": "Continue self-hosting static assets or pinning integrity hashes for external CDNs.",
            "evidence": result,
            "raw_telemetry": result,
        }

    if trust_score < 70 or missing_sri > 0:
        return {
            "id": "supply_chain",
            "category": "exposure",
            "title": f"Third-party supply-chain exposure (Trust Score {trust_score}/100)",
            "severity": "warning",
            "status": "WARNING",
            "summary": (
                f"Detected {vendor_count} external vendor origin(s) with {missing_sri} unverified "
                f"script/stylesheet tag(s) missing SRI."
            ),
            "why_it_matters": (
                "Each unpinned external script runs with full DOM privileges in your visitors' browsers; "
                "a compromise at any upstream CDN vendor impacts your origin."
            ),
            "recommendation": "Pin SHA-384 integrity hashes on third-party tags, self-host critical libraries, and restrict CSP connect-src/script-src.",
            "remediation": "Pin SHA-384 integrity hashes on third-party tags, self-host critical libraries, and restrict CSP connect-src/script-src.",
            "evidence": result,
            "raw_telemetry": result,
        }

    return {
        "id": "supply_chain",
        "category": "exposure",
        "title": f"Third-party supply chain verified (Trust Score {trust_score}/100)",
        "severity": "info",
        "status": "SECURE",
        "summary": f"Mapped {vendor_count} external origin(s) across scripts, styles, and CSP with SRI verification intact.",
        "why_it_matters": "Tracking third-party ASNs and enforcing SRI limits blast radius from upstream CDN breaches.",
        "recommendation": "Audit external vendor list periodically and remove unused script origins.",
        "remediation": "Audit external vendor list periodically and remove unused script origins.",
        "evidence": result,
        "raw_telemetry": result,
    }
