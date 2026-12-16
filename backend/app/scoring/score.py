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


def _normalize_finding(finding: dict) -> dict:
    """Ensure every finding includes UI keys, unified schema keys, and compliance tags."""
    severity = finding.get("severity", "info")
    if "status" not in finding:
        finding["status"] = SEVERITY_TO_STATUS.get(severity, "INFO")
    if "remediation" not in finding and "recommendation" in finding:
        finding["remediation"] = finding["recommendation"]
    if "raw_telemetry" not in finding and "evidence" in finding:
        finding["raw_telemetry"] = finding["evidence"]
    if "compliance" not in finding:
        finding["compliance"] = get_finding_compliance(finding.get("id"))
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
