def interpret_exposure(result: dict) -> list[dict]:
    """Convert exposure and well-known endpoint checks into findings."""
    findings: list[dict] = []

    git_exposed = result.get("git_exposed", False)
    env_exposed = result.get("env_exposed", False)
    ds_store_exposed = result.get("ds_store_exposed", False)

    if git_exposed or env_exposed or ds_store_exposed:
        exposed_items = []
        if git_exposed:
            exposed_items.append("/.git/HEAD")
        if env_exposed:
            exposed_items.append("/.env")
        if ds_store_exposed:
            exposed_items.append("/.DS_Store")

        telemetry = {
            "git_exposed": git_exposed,
            "env_exposed": env_exposed,
            "ds_store_exposed": ds_store_exposed,
        }
        findings.append({
            "id": "exposed_files",
            "category": "exposure",
            "title": f"Sensitive file(s) publicly exposed ({', '.join(exposed_items)})",
            "severity": "critical",
            "status": "CRITICAL",
            "summary": f"Public HTTP access succeeded for {', '.join(exposed_items)}.",
            "why_it_matters": (
                "Exposed .env, .git, or .DS_Store files can leak database credentials, API keys, "
                "directory structures, and source code."
            ),
            "recommendation": (
                "Immediately block public access to dotfiles, rotate any exposed secrets, "
                "and verify web server rewrite rules."
            ),
            "remediation": (
                "Immediately block public access to dotfiles, rotate any exposed secrets, "
                "and verify web server rewrite rules."
            ),
            "fix_snippet": {
                "language": "nginx",
                "label": "NGINX BLOCK DOTFILES",
                "code": "location ~ /\\.(?!well-known) {\n  deny all;\n  return 404;\n}",
            },
            "evidence": telemetry,
            "raw_telemetry": telemetry,
        })
    else:
        telemetry = {
            "git_exposed": False,
            "env_exposed": False,
            "ds_store_exposed": False,
            "robots_sensitive_paths": result.get("robots_sensitive_paths", []),
        }
        findings.append({
            "id": "exposed_files",
            "category": "exposure",
            "title": "No sensitive dotfiles exposed (/.git, /.env, /.DS_Store)",
            "severity": "info",
            "status": "SECURE",
            "summary": "Checked /.git/HEAD, /.env, and /.DS_Store; none returned exposed repository, secret, or directory metadata.",
            "why_it_matters": "Prevents accidental leakage of source code and production secrets.",
            "recommendation": "Keep dotfile blocking enabled at the web server or CDN layer.",
            "remediation": "Keep dotfile blocking enabled at the web server or CDN layer.",
            "evidence": telemetry,
            "raw_telemetry": telemetry,
        })

    if result.get("security_txt_present"):
        findings.append({
            "id": "security_txt",
            "category": "exposure",
            "title": "security.txt is published",
            "severity": "info",
            "status": "SECURE",
            "summary": "Found a valid /.well-known/security.txt disclosure policy.",
            "why_it_matters": "Gives security researchers a clear, verified channel to report vulnerabilities responsibly.",
            "recommendation": "Keep Contact and Expires fields in security.txt up to date.",
            "remediation": "Keep Contact and Expires fields in security.txt up to date.",
            "evidence": {"security_txt_present": True},
            "raw_telemetry": {"security_txt_present": True},
        })
    else:
        findings.append({
            "id": "security_txt",
            "category": "exposure",
            "title": "security.txt is not published",
            "severity": "warning",
            "status": "WARNING",
            "summary": "No /.well-known/security.txt file was found.",
            "why_it_matters": "Researchers may struggle to find the right security contact for responsible disclosure.",
            "recommendation": "Host an RFC 9116 security.txt file under /.well-known/security.txt.",
            "remediation": "Host an RFC 9116 security.txt file under /.well-known/security.txt.",
            "fix_snippet": {
                "language": "http",
                "label": "/.well-known/security.txt",
                "code": "Contact: mailto:security@yourdomain.com\nExpires: 2027-12-31T23:59:00.000Z\nPreferred-Languages: en",
            },
            "evidence": {"security_txt_present": False},
            "raw_telemetry": {"security_txt_present": False},
        })

    well_known_telemetry = {
        "change_password_present": result.get("change_password_present", False),
        "sitemap_present": result.get("sitemap_present", False),
        "robots_present": result.get("robots_present", False),
        "robots_sensitive_paths": result.get("robots_sensitive_paths", []),
    }
    findings.append({
        "id": "well_known_discovery",
        "category": "exposure",
        "title": "Well-known endpoints & crawl metadata",
        "severity": "info",
        "status": "INFO",
        "summary": (
            f"change-password: {'present' if well_known_telemetry['change_password_present'] else 'absent'}, "
            f"sitemap.xml: {'present' if well_known_telemetry['sitemap_present'] else 'absent'}, "
            f"robots.txt: {'present' if well_known_telemetry['robots_present'] else 'absent'}."
        ),
        "why_it_matters": "RFC 8615 /.well-known/change-password helps password managers rotate compromised credentials; robots.txt/sitemap.xml reveal public crawl surface.",
        "recommendation": "Review robots.txt and sitemap.xml so administrative or staging paths are not inadvertently listed.",
        "remediation": "Review robots.txt and sitemap.xml so administrative or staging paths are not inadvertently listed.",
        "evidence": well_known_telemetry,
        "raw_telemetry": well_known_telemetry,
    })

    return findings
