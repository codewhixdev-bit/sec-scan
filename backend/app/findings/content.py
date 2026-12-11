def interpret_content(result: dict) -> list[dict]:
    """Convert HTML mixed-content and SRI scan results into findings."""
    findings: list[dict] = []

    if not result.get("analyzed"):
        findings.append({
            "id": "mixed_content",
            "category": "exposure",
            "title": "HTML content checks skipped (non-HTML or unreachable)",
            "severity": "info",
            "summary": "The target did not return an HTML body for mixed-content or SRI inspection.",
            "why_it_matters": "APIs and non-HTML endpoints do not load browser subresources.",
            "recommendation": "No action needed if this domain serves API/JSON content.",
            "evidence": result,
        })
        return findings

    mixed_count = result.get("mixed_content_count", 0)
    if mixed_count > 0:
        findings.append({
            "id": "mixed_content",
            "category": "exposure",
            "title": f"Mixed content detected ({mixed_count} HTTP resource(s))",
            "severity": "warning",
            "summary": f"Found {mixed_count} resource reference(s) using insecure http:// URLs inside HTTPS HTML.",
            "why_it_matters": "Loading scripts or assets over HTTP on an HTTPS page weakens encryption and triggers browser warnings.",
            "recommendation": "Update all embedded script, style, image, and iframe URLs to https://.",
            "evidence": {
                "mixed_content_count": mixed_count,
                "mixed_assets": result.get("mixed_assets", []),
            },
        })
    else:
        findings.append({
            "id": "mixed_content",
            "category": "exposure",
            "title": "No mixed content detected in HTML",
            "severity": "info",
            "summary": "All scanned HTML resource references use secure URLs or relative paths.",
            "why_it_matters": "Keeps the HTTPS lock intact without insecure subresource loads.",
            "recommendation": "Consider adding CSP upgrade-insecure-requests as defense-in-depth.",
            "evidence": {"mixed_content_count": 0},
        })

    scripts_missing = result.get("scripts_missing_sri", [])
    styles_missing = result.get("styles_missing_sri", [])
    total_missing = len(scripts_missing) + len(styles_missing)

    if total_missing > 0:
        findings.append({
            "id": "sri",
            "category": "exposure",
            "title": f"Third-party assets missing Subresource Integrity ({total_missing})",
            "severity": "warning",
            "summary": (
                f"Detected {len(scripts_missing)} external script(s) and {len(styles_missing)} "
                "external stylesheet(s) without integrity hashes."
            ),
            "why_it_matters": "If a third-party CDN is compromised, missing SRI allows tampered code execution.",
            "recommendation": "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to static CDN tags.",
            "fix_snippet": {
                "language": "html",
                "label": "SRI ATTRIBUTE EXAMPLE",
                "code": '<script src="https://cdn.example.com/lib.js"\n        integrity="sha384-..."\n        crossorigin="anonymous"></script>',
            },
            "evidence": {
                "scripts_missing_sri": scripts_missing,
                "styles_missing_sri": styles_missing,
            },
        })
    else:
        findings.append({
            "id": "sri",
            "category": "exposure",
            "title": "Subresource Integrity check passed",
            "severity": "info",
            "summary": "No unverified third-party script or stylesheet tags without SRI were found.",
            "why_it_matters": "Protects against supply-chain tampering on external CDN assets.",
            "recommendation": "Continue pinning hashes whenever adding third-party CDN scripts.",
            "evidence": {
                "third_party_scripts": result.get("third_party_scripts", 0),
                "third_party_styles": result.get("third_party_styles", 0),
            },
        })

    return findings
