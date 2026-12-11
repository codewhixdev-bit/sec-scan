def interpret_exposure(result: dict) -> list[dict]:
    """Convert exposure and well-known endpoint checks into findings."""
    findings: list[dict] = []

    git_exposed = result.get("git_exposed", False)
    env_exposed = result.get("env_exposed", False)

    if git_exposed or env_exposed:
        exposed_items = []
        if git_exposed:
            exposed_items.append("/.git/HEAD")
        if env_exposed:
            exposed_items.append("/.env")

        findings.append({
            "id": "exposed_files",
            "category": "exposure",
            "title": f"Sensitive file(s) publicly exposed ({', '.join(exposed_items)})",
            "severity": "critical",
            "summary": f"Public HTTP access succeeded for {', '.join(exposed_items)}.",
            "why_it_matters": (
                "Exposed .env or .git metadata can leak database credentials, API keys, "
                "and full application source code."
            ),
            "recommendation": (
                "Immediately block public access to dotfiles, rotate any exposed secrets, "
                "and verify web server rewrite rules."
            ),
            "fix_snippet": {
                "language": "nginx",
                "label": "NGINX BLOCK DOTFILES",
                "code": "location ~ /\\.(?!well-known) {\n  deny all;\n  return 404;\n}",
            },
            "evidence": {
                "git_exposed": git_exposed,
                "env_exposed": env_exposed,
            },
        })
    else:
        findings.append({
            "id": "exposed_files",
            "category": "exposure",
            "title": "No sensitive dotfiles exposed (/.git, /.env)",
            "severity": "info",
            "summary": "Checked /.git/HEAD and /.env; neither returned exposed repository or environment data.",
            "why_it_matters": "Prevents accidental leakage of source code and production secrets.",
            "recommendation": "Keep dotfile blocking enabled at the web server or CDN layer.",
            "evidence": {
                "git_exposed": False,
                "env_exposed": False,
                "robots_sensitive_paths": result.get("robots_sensitive_paths", []),
            },
        })

    if result.get("security_txt_present"):
        findings.append({
            "id": "security_txt",
            "category": "exposure",
            "title": "security.txt is published",
            "severity": "info",
            "summary": "Found a valid /.well-known/security.txt disclosure policy.",
            "why_it_matters": "Gives security researchers a clear, verified channel to report vulnerabilities responsibly.",
            "recommendation": "Keep Contact and Expires fields in security.txt up to date.",
            "evidence": {"security_txt_present": True},
        })
    else:
        findings.append({
            "id": "security_txt",
            "category": "exposure",
            "title": "security.txt is not published",
            "severity": "warning",
            "summary": "No /.well-known/security.txt file was found.",
            "why_it_matters": "Researchers may struggle to find the right security contact for responsible disclosure.",
            "recommendation": "Host a RFC 9116 security.txt file under /.well-known/security.txt.",
            "fix_snippet": {
                "language": "http",
                "label": "/.well-known/security.txt",
                "code": "Contact: mailto:security@yourdomain.com\nExpires: 2027-12-31T23:59:00.000Z\nPreferred-Languages: en",
            },
            "evidence": {"security_txt_present": False},
        })

    return findings
