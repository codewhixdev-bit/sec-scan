def correlate_attack_chains(findings: list[dict], checks: dict) -> list[dict]:
    """
    Post-check deterministic correlation engine linking co-occurring weaknesses
    into prioritized real-world exploit paths.
    """
    by_id = {f.get("id"): f for f in findings if f.get("id")}
    chains: list[dict] = []

    def is_weak(fid: str) -> bool:
        f = by_id.get(fid)
        return bool(f and f.get("severity") in ("warning", "critical"))

    # 1. Session Hijack Chain: permissive CORS + weak cookies
    if is_weak("cors_audit") and is_weak("cookies"):
        chains.append({
            "id": "session_hijack_chain",
            "title": "Cross-Origin Session Hijack Chain",
            "severity": "critical",
            "linked_finding_ids": ["cors_audit", "cookies"],
            "attack_narrative": (
                "Permissive CORS headers combined with cookies missing Secure/HttpOnly/SameSite "
                "allow an attacker-controlled origin to forge cross-site requests and harvest session state."
            ),
            "mitigation_priority": "P0 — Lock down Access-Control-Allow-Origin and enforce Secure; HttpOnly; SameSite=Lax on cookies.",
        })

    # 2. Subdomain Takeover Chain: dangling CNAME + cookies or missing HSTS includeSubDomains
    hsts_parsed = checks.get("headers", {}).get("result", {}).get("parsed", {}).get("hsts", {})
    cookie_count = len(checks.get("headers", {}).get("result", {}).get("cookies", []))
    if by_id.get("subdomain_takeover", {}).get("severity") == "critical" and (
        cookie_count > 0 or not hsts_parsed.get("include_subdomains")
    ):
        linked = ["subdomain_takeover"]
        if cookie_count > 0:
            linked.append("cookies")
        if not hsts_parsed.get("include_subdomains"):
            linked.append("hsts")
        chains.append({
            "id": "subdomain_takeover_chain",
            "title": "Subdomain Takeover & Cookie Scope Chain",
            "severity": "critical",
            "linked_finding_ids": linked,
            "attack_narrative": (
                "A dangling cloud CNAME enables an attacker to host trusted content under your domain, "
                "potentially reading parent-domain cookies or bypassing HSTS subdomain protections."
            ),
            "mitigation_priority": "P0 — Remove the unclaimed CNAME immediately and enable HSTS includeSubDomains.",
        })

    # 3. XSS-to-Account-Takeover Chain: missing/weak CSP + (missing SRI or weak cookies)
    if is_weak("csp") and (is_weak("sri") or is_weak("cookies") or is_weak("supply_chain")):
        linked = ["csp"]
        for extra in ("sri", "supply_chain", "cookies"):
            if is_weak(extra):
                linked.append(extra)
        chains.append({
            "id": "xss_ato_chain",
            "title": "XSS-to-Account-Takeover Chain",
            "severity": "critical" if is_weak("cookies") else "warning",
            "linked_finding_ids": linked,
            "attack_narrative": (
                "Absent or permissive Content-Security-Policy paired with unverified third-party scripts "
                "or JS-accessible cookies creates a direct script-injection path to session theft."
            ),
            "mitigation_priority": "P1 — Deploy strict nonce/hash CSP, pin SRI hashes on external scripts, and enforce HttpOnly cookies.",
        })

    # 4. Domain Spoofing Chain: missing strict SPF + un-enforced DMARC (+ missing DKIM)
    has_mx = bool(checks.get("mx", {}).get("result", {}).get("has_mx"))
    if is_weak("spf") and is_weak("dmarc"):
        linked = ["spf", "dmarc"]
        if is_weak("dkim"):
            linked.append("dkim")
        chains.append({
            "id": "domain_spoofing_chain",
            "title": "Phishing & Direct Domain Spoofing Chain",
            "severity": "critical" if has_mx else "warning",
            "linked_finding_ids": linked,
            "attack_narrative": (
                "Without strict SPF (-all) and enforcing DMARC (p=reject), attackers can send "
                "high-deliverability phishing emails impersonating your domain."
            ),
            "mitigation_priority": "P1 — Publish aligned DKIM/SPF (-all) and upgrade DMARC to p=quarantine -> p=reject.",
        })

    # 5. Client Secret & API Recon Chain: leaked JS secret / exposed dotfile + exposed OpenAPI
    if (
        by_id.get("js_bundle_secrets", {}).get("severity") == "critical"
        or by_id.get("exposed_files", {}).get("severity") == "critical"
    ) and is_weak("exposed_api_specs"):
        linked = [
            fid
            for fid in ("js_bundle_secrets", "exposed_files", "exposed_api_specs")
            if is_weak(fid)
        ]
        chains.append({
            "id": "secret_api_chain",
            "title": "Credential Leak & API Enumeration Chain",
            "severity": "critical",
            "linked_finding_ids": linked,
            "attack_narrative": (
                "Hardcoded credentials or exposed environment files alongside public OpenAPI/Swagger "
                "schemas let attackers immediately map and abuse privileged API endpoints."
            ),
            "mitigation_priority": "P0 — Rotate exposed secrets, block dotfiles, and disable public Swagger/OpenAPI docs.",
        })

    return chains
