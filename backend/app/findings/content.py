def interpret_content(result: dict) -> list[dict]:
    """Convert HTML mixed-content, SRI, and tech-stack fingerprinting results into findings."""
    findings: list[dict] = []

    if not result.get("analyzed"):
        findings.append({
            "id": "mixed_content",
            "category": "exposure",
            "title": "HTML content checks skipped (non-HTML or unreachable)",
            "severity": "info",
            "status": "INFO",
            "summary": "The target did not return an HTML body for mixed-content, SRI, or tech-stack inspection.",
            "why_it_matters": "APIs and non-HTML endpoints do not load browser subresources.",
            "recommendation": "No action needed if this domain serves API/JSON content.",
            "remediation": "No action needed if this domain serves API/JSON content.",
            "evidence": result,
            "raw_telemetry": result,
        })
        return findings

    mixed_count = result.get("mixed_content_count", 0)
    if mixed_count > 0:
        findings.append({
            "id": "mixed_content",
            "category": "exposure",
            "title": f"Mixed content detected ({mixed_count} HTTP resource(s))",
            "severity": "warning",
            "status": "WARNING",
            "summary": f"Found {mixed_count} resource reference(s) using insecure http:// URLs inside HTTPS HTML.",
            "why_it_matters": "Loading scripts or assets over HTTP on an HTTPS page weakens encryption and triggers browser warnings.",
            "recommendation": "Update all embedded script, style, image, and iframe URLs to https://.",
            "remediation": "Update all embedded script, style, image, and iframe URLs to https://.",
            "evidence": {
                "mixed_content_count": mixed_count,
                "mixed_assets": result.get("mixed_assets", []),
            },
            "raw_telemetry": {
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
            "status": "SECURE",
            "summary": "All scanned HTML resource references use secure URLs or relative paths.",
            "why_it_matters": "Keeps the HTTPS lock intact without insecure subresource loads.",
            "recommendation": "Consider adding CSP upgrade-insecure-requests as defense-in-depth.",
            "remediation": "Consider adding CSP upgrade-insecure-requests as defense-in-depth.",
            "evidence": {"mixed_content_count": 0},
            "raw_telemetry": {"mixed_content_count": 0},
        })

    scripts_missing = result.get("scripts_missing_sri", [])
    styles_missing = result.get("styles_missing_sri", [])
    total_missing = len(scripts_missing) + len(styles_missing)

    if total_missing > 0:
        sri_tel = {
            "scripts_missing_sri": scripts_missing,
            "styles_missing_sri": styles_missing,
        }
        findings.append({
            "id": "sri",
            "category": "exposure",
            "title": f"Third-party assets missing Subresource Integrity ({total_missing})",
            "severity": "warning",
            "status": "WARNING",
            "summary": (
                f"Detected {len(scripts_missing)} external script(s) and {len(styles_missing)} "
                "external stylesheet(s) without integrity hashes."
            ),
            "why_it_matters": "If a third-party CDN is compromised, missing SRI allows tampered code execution.",
            "recommendation": "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to static CDN tags.",
            "remediation": "Add integrity=\"sha384-...\" and crossorigin=\"anonymous\" to static CDN tags.",
            "fix_snippet": {
                "language": "html",
                "label": "SRI ATTRIBUTE EXAMPLE",
                "code": '<script src="https://cdn.example.com/lib.js"\n        integrity="sha384-..."\n        crossorigin="anonymous"></script>',
            },
            "evidence": sri_tel,
            "raw_telemetry": sri_tel,
        })
    else:
        sri_tel = {
            "third_party_scripts": result.get("third_party_scripts", 0),
            "third_party_styles": result.get("third_party_styles", 0),
        }
        findings.append({
            "id": "sri",
            "category": "exposure",
            "title": "Subresource Integrity check passed",
            "severity": "info",
            "status": "SECURE",
            "summary": "No unverified third-party script or stylesheet tags without SRI were found.",
            "why_it_matters": "Protects against supply-chain tampering on external CDN assets.",
            "recommendation": "Continue pinning hashes whenever adding third-party CDN scripts.",
            "remediation": "Continue pinning hashes whenever adding third-party CDN scripts.",
            "evidence": sri_tel,
            "raw_telemetry": sri_tel,
        })

    # Tech stack & outdated JS libraries (Informational)
    frameworks = result.get("frameworks", [])
    js_libs = result.get("js_libraries", [])
    outdated = result.get("outdated_libraries", [])
    tech_telemetry = {
        "frameworks": frameworks,
        "meta_generators": result.get("meta_generators", []),
        "js_libraries": js_libs,
        "outdated_libraries": outdated,
    }

    if outdated:
        lib_desc = ", ".join(
            f"{item['library']} {item['version']} (< {item['min_recommended']})"
            for item in outdated
        )
        findings.append({
            "id": "tech_stack",
            "category": "exposure",
            "title": f"Outdated client-side JS library detected ({lib_desc})",
            "severity": "warning",
            "status": "WARNING",
            "summary": (
                f"Detected outdated frontend libraries: {lib_desc}."
                + (f" Stack: {', '.join(frameworks)}." if frameworks else "")
            ),
            "why_it_matters": "Older versions of jQuery and Bootstrap have known DOM-XSS vulnerabilities.",
            "recommendation": "Upgrade jQuery (>= 3.5.0) and Bootstrap (>= 4.3.1 / 5.x) to patched releases.",
            "remediation": "Upgrade jQuery (>= 3.5.0) and Bootstrap (>= 4.3.1 / 5.x) to patched releases.",
            "evidence": tech_telemetry,
            "raw_telemetry": tech_telemetry,
        })
    else:
        findings.append({
            "id": "tech_stack",
            "category": "exposure",
            "title": (
                f"Tech stack fingerprinted ({', '.join(frameworks)})"
                if frameworks
                else "No known CMS or outdated JS libraries detected"
            ),
            "severity": "info",
            "status": "INFO",
            "summary": (
                f"Detected framework(s)/CMS: {', '.join(frameworks)}."
                if frameworks
                else "No common CMS markers or outdated jQuery/Bootstrap scripts were identified."
            ),
            "why_it_matters": "Passive fingerprinting reveals which frameworks and client libraries are visible to attackers.",
            "recommendation": "Keep detected CMS plugins and frontend dependencies patched, and strip unnecessary meta generator tags.",
            "remediation": "Keep detected CMS plugins and frontend dependencies patched, and strip unnecessary meta generator tags.",
            "evidence": tech_telemetry,
            "raw_telemetry": tech_telemetry,
        })

    return findings


def interpret_js_secrets(result: dict) -> dict:
    """Convert client-side JS bundle secret scan results into a finding."""
    secrets = result.get("secrets_found", [])
    telemetry = {
        "scripts_scanned": result.get("scripts_scanned", 0),
        "script_urls": result.get("script_urls", []),
        "secrets_found": secrets,
    }

    if secrets:
        types = sorted({s["type"] for s in secrets})
        return {
            "id": "js_bundle_secrets",
            "category": "exposure",
            "title": f"Leaked secret(s) detected in public JS bundle ({', '.join(types)})",
            "severity": "critical",
            "status": "CRITICAL",
            "summary": (
                f"Scanned {telemetry['scripts_scanned']} same-origin JS bundle(s) and found "
                f"{len(secrets)} potential hardcoded secret(s): "
                + ", ".join(f"{s['type']} ({s['masked']})" for s in secrets[:5])
            ),
            "why_it_matters": (
                "Private API keys or service tokens embedded in client-side JavaScript are "
                "publicly readable by any visitor and can lead to account or cloud compromise."
            ),
            "recommendation": (
                "Revoke and rotate the exposed key(s) immediately, move secret-bearing calls to "
                "a backend proxy, and add pre-commit/CI secret scanning."
            ),
            "remediation": (
                "Revoke and rotate the exposed key(s) immediately, move secret-bearing calls to "
                "a backend proxy, and add pre-commit/CI secret scanning."
            ),
            "evidence": telemetry,
            "raw_telemetry": telemetry,
        }

    return {
        "id": "js_bundle_secrets",
        "category": "exposure",
        "title": "No leaked secrets detected in scanned JS bundles",
        "severity": "info",
        "status": "SECURE",
        "summary": (
            f"Scanned {telemetry['scripts_scanned']} same-origin JS bundle(s) for AWS, Stripe, "
            "Google API, and service JWT keys; none found."
        ),
        "why_it_matters": "Keeping private credentials out of frontend bundles prevents client-side secret harvesting.",
        "recommendation": "Continue keeping private keys server-side and using automated secret scanning in CI.",
        "remediation": "Continue keeping private keys server-side and using automated secret scanning in CI.",
        "evidence": telemetry,
        "raw_telemetry": telemetry,
    }
