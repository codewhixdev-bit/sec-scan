from app.scoring.compliance import build_compliance_summary, get_finding_compliance

CHECK_WEIGHTS = {
    # Transport (35)
    "https": 15,
    "tls": 20,
    # Browser Defense (35)
    "hsts": 8,
    "csp": 8,
    "x_content_type_options": 5,
    "clickjacking": 5,
    "referrer_policy": 3,
    "permissions_policy": 3,
    "cookies": 3,
    # Email Authentication (20)
    "spf": 10,
    "dmarc": 10,
    # Exposure & Content (10)
    "exposed_files": 5,
    "mixed_content": 5,
}

CATEGORY_LABELS = {
    "transport": "Transport Security",
    "browser_defense": "Browser Defense",
    "email_auth": "Email Authentication",
    "dns_security": "DNS Security",
    "exposure": "Exposure & Content",
}

SEVERITY_TO_STATUS = {
    "critical": "CRITICAL",
    "warning": "WARNING",
    "info": "SECURE",
}


def points_for_severity(check_id: str, severity: str | None) -> float:
    """
    Convert finding severity into score points.
    info=full, warning=half, critical/other=0.
    """
    weight = CHECK_WEIGHTS.get(check_id, 0)
    if weight == 0:
        return 0.0
    if severity == "info":
        return float(weight)
    if severity == "warning":
        return weight / 2
    return 0.0


def update_summary(severity: str | None, counters: dict) -> None:
    if severity == "info":
        counters["passed"] += 1
    elif severity == "warning":
        counters["warnings"] += 1
    elif severity == "critical":
        counters["critical"] += 1
    else:
        counters["not_checked"] += 1


def _derive_finding_diff(finding: dict) -> tuple[str, str]:
    """Derive human-readable (current_value, recommended_value) diff strings for any finding."""
    fid = finding.get("id")
    ev = finding.get("evidence") or finding.get("raw_telemetry") or {}
    sev = finding.get("severity", "info")

    if fid == "tls":
        if not ev.get("valid"):
            curr = "INVALID / UNREACHABLE"
        else:
            ver = ev.get("tls_version") or "Unknown"
            cipher = ev.get("cipher_suite") or ""
            legacy = ev.get("legacy_tls_supported") or []
            curr = f"{ver}{f' ({cipher})' if cipher else ''}{f' [legacy: {chr(44).join(legacy)}]' if legacy else ''}"
        return curr, "TLSv1.3 (modern AEAD + PQC KEM, TLS 1.0/1.1 disabled)"

    if fid == "spf":
        recs = ev.get("records") or []
        return (recs[0] if recs else "MISSING"), 'v=spf1 include:_spf.yourprovider.com -all'

    if fid == "dmarc":
        recs = ev.get("records") or []
        return (recs[0] if recs else "MISSING"), 'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s'

    if fid == "dkim":
        selectors = ev.get("active_selectors") or []
        return (", ".join(selectors) if selectors else "MISSING"), "2048-bit RSA or Ed25519 DKIM key under <selector>._domainkey"

    if fid == "email_spoofing_matrix":
        m = ev.get("spoofing_matrix") or {}
        return (
            f"Direct={m.get('direct_domain_spoofing', 'UNKNOWN')}, Sub={m.get('subdomain_spoofing', 'UNKNOWN')}",
            "Direct=PROTECTED, Sub=PROTECTED, Parked=PROTECTED",
        )

    if fid == "email_transport":
        flags = [k for k in ("mta_sts_present", "tls_rpt_present", "bimi_present") if ev.get(k)]
        return (", ".join(flags) if flags else "MISSING"), "MTA-STS (v=STSv1) + TLS-RPT (v=TLSRPTv1)"

    if fid == "dnssec":
        recs = ev.get("records") or []
        return (recs[0] if recs else "MISSING"), "Valid DS delegation record published at registrar"

    if fid == "subdomain_takeover":
        vuln = ev.get("vulnerable") or []
        if vuln:
            return f"{vuln[0].get('host')} -> {vuln[0].get('cname')}", "Remove dangling CNAME or claim cloud target"
        return "NO DANGLING CNAMES", "No unclaimed external cloud CNAMEs"

    if fid == "ct_logs":
        subs = ev.get("subdomains") or []
        issuers = ev.get("issuers") or []
        return (
            f"{len(subs)} subdomain(s), {len(issuers)} CA(s)" if ev.get("available") else "UNAVAILABLE"
        ), "Authorized CAs only in public Certificate Transparency logs"

    if fid == "asn_intel":
        return (
            f"AS{ev.get('asn')} ({ev.get('org_name') or 'Unknown'})" if ev.get("available") else "UNAVAILABLE"
        ), "Expected CDN/origin Autonomous System and BGP prefix"

    if fid == "exposed_files":
        exposed = [k for k in ("git_exposed", "env_exposed", "ds_store_exposed") if ev.get(k)]
        return (", ".join(exposed) if exposed else "BLOCKED (404/403)"), "Deny public HTTP access to /.git, /.env, /.DS_Store"

    if fid == "exposed_api_specs":
        specs = ev.get("exposed_api_specs") or []
        return (", ".join(specs) if specs else "NOT EXPOSED"), "Disable or authenticate OpenAPI/Swagger routes in production"

    if fid == "security_txt":
        return (
            ev.get("expires") or ("PRESENT" if ev.get("present") else "MISSING")
        ), "Published /.well-known/security.txt with future Expires (>14d)"

    if fid == "mixed_content":
        cnt = ev.get("mixed_content_count", 0)
        return (f"{cnt} http:// asset(s)" if cnt else "0 http:// assets"), "All subresources served over https://"

    if fid == "sri":
        miss = len(ev.get("scripts_missing_sri") or []) + len(ev.get("styles_missing_sri") or [])
        return (f"{miss} tag(s) missing integrity=" if miss else "ALL PINNED / NONE MISSING"), 'integrity="sha384-..." crossorigin="anonymous"'

    if fid == "tech_stack":
        outdated = ev.get("outdated_libraries") or []
        if outdated:
            return ", ".join(f"{x.get('library')} {x.get('version')}" for x in outdated), "Patched jQuery (>=3.5.0) & Bootstrap (>=4.3.1)"
        fw = ev.get("frameworks") or []
        return (", ".join(fw) if fw else "NO LEGACY JS DETECTED"), "Up-to-date frameworks without leaked generator tags"

    if fid == "js_bundle_secrets":
        secrets = ev.get("secrets_found") or []
        return (f"{len(secrets)} potential key(s) detected" if secrets else "0 SECRETS FOUND"), "Zero hardcoded API keys or service tokens in client JS"

    if fid == "supply_chain":
        return (
            f"Trust {ev.get('trust_score', 100)}/100 ({ev.get('vendor_count', 0)} vendors)"
        ), "Minimal external vendors with SRI integrity enforcement"

    fix = finding.get("fix_snippet")
    rec_fallback = (
        fix.get("code")
        if isinstance(fix, dict) and fix.get("code")
        else (finding.get("recommendation") or "Maintain hardened configuration")
    )
    curr_fallback = (
        "SECURE"
        if sev == "info"
        else ("MISCONFIGURED" if sev in ("warning", "critical") else "OBSERVED")
    )
    return curr_fallback, str(rec_fallback)


def _normalize_finding(finding: dict) -> dict:
    """Ensure every finding includes UI keys, unified schema keys, diff fields, and compliance tags."""
    severity = finding.get("severity", "info")
    if "status" not in finding:
        finding["status"] = SEVERITY_TO_STATUS.get(severity, "INFO")
    if "remediation" not in finding and "recommendation" in finding:
        finding["remediation"] = finding["recommendation"]
    if "raw_telemetry" not in finding and "evidence" in finding:
        finding["raw_telemetry"] = finding["evidence"]
    if "compliance" not in finding:
        finding["compliance"] = get_finding_compliance(finding.get("id"))
    if not finding.get("current_value") or not finding.get("recommended_value"):
        curr_def, rec_def = _derive_finding_diff(finding)
        finding.setdefault("current_value", curr_def)
        finding.setdefault("recommended_value", rec_def)
    return finding


def _collect_findings(checks: dict) -> list[dict]:
    """Flatten single and list findings from checks in deterministic order."""
    collected: list[dict] = []

    ordered_single = ["https", "http3", "tls"]
    ordered_multi = ["headers", "content", "exposure"]
    ordered_dns = [
        "js_secrets",
        "supply_chain",
        "spf",
        "dmarc",
        "dkim",
        "email_spoofing_matrix",
        "email_transport",
        "dnssec",
        "caa",
        "ns_redundancy",
        "subdomain_takeover",
        "ct_logs",
        "asn_intel",
    ]

    for key in ordered_single:
        block = checks.get(key)
        if block and block.get("finding"):
            collected.append(_normalize_finding(block["finding"]))

    for key in ordered_multi:
        block = checks.get(key)
        if block and block.get("findings"):
            collected.extend(_normalize_finding(f) for f in block["findings"])

    for key in ordered_dns:
        block = checks.get(key)
        if block and block.get("finding"):
            collected.append(_normalize_finding(block["finding"]))

    return collected


def calculate_score(checks: dict) -> dict:
    """
    Calculate the 0-100 security score, summary counters, and per-category scores.
    Informational checks (cors_audit, dkim, subdomain_takeover, ct_logs,
    well_known_discovery, tech_stack, dnssec, caa, email_transport, cross_origin,
    info_disclosure, sri, security_txt) affect summary counts but have weight 0.
    """
    findings = _collect_findings(checks)

    score = 0.0
    counters = {"passed": 0, "warnings": 0, "critical": 0, "not_checked": 0}

    category_stats: dict[str, dict] = {
        cat: {
            "label": label,
            "earned": 0.0,
            "possible": 0,
            "passed": 0,
            "warnings": 0,
            "critical": 0,
        }
        for cat, label in CATEGORY_LABELS.items()
    }

    seen_scored: set[str] = set()

    for finding in findings:
        fid = finding.get("id")
        cat = finding.get("category", "exposure")
        severity = finding.get("severity")

        update_summary(severity, counters)

        if cat in category_stats:
            if severity == "info":
                category_stats[cat]["passed"] += 1
            elif severity == "warning":
                category_stats[cat]["warnings"] += 1
            elif severity == "critical":
                category_stats[cat]["critical"] += 1

        if fid in CHECK_WEIGHTS and fid not in seen_scored:
            seen_scored.add(fid)
            pts = points_for_severity(fid, severity)
            score += pts
            if cat in category_stats:
                category_stats[cat]["earned"] += pts
                category_stats[cat]["possible"] += CHECK_WEIGHTS[fid]

    for check_id in CHECK_WEIGHTS:
        if check_id not in seen_scored:
            counters["not_checked"] += 1

    score = max(0.0, min(score, 100.0))
    if score.is_integer():
        score = int(score)

    categories_out = {}
    for cat, st in category_stats.items():
        possible = st["possible"]
        pct = round((st["earned"] / possible) * 100) if possible > 0 else None
        categories_out[cat] = {
            "label": st["label"],
            "score": pct,
            "earned": int(st["earned"]) if float(st["earned"]).is_integer() else st["earned"],
            "possible": possible,
            "passed": st["passed"],
            "warnings": st["warnings"],
            "critical": st["critical"],
        }

    compliance_summary = build_compliance_summary(findings)

    return {
        "score": score,
        "summary": counters,
        "categories": categories_out,
        "compliance_summary": compliance_summary,
        "findings": findings,
    }
