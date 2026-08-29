# backend/app/scoring/score.py


CHECK_WEIGHTS = {
    "https": 20,
    "tls": 20,
    "hsts": 10,
    "csp": 10,
    "x_content_type_options": 10,
    "referrer_policy": 5,
    "permissions_policy": 5,
    "spf": 10,
    "dmarc": 10,
}


def points_for_severity(
    check_name: str,
    severity: str | None,
) -> float:
    """
    Convert a finding severity into score points.

    INFO     = full points
    WARNING  = half points
    CRITICAL = zero points
    UNKNOWN  = zero points
    """

    weight = CHECK_WEIGHTS[check_name]

    if severity == "info":
        return float(weight)

    if severity == "warning":
        return weight / 2

    if severity == "critical":
        return 0.0

    return 0.0


def update_summary(
    severity: str | None,
    counters: dict,
) -> None:
    """
    Update summary counters for all findings.
    """

    if severity == "info":
        counters["passed"] += 1

    elif severity == "warning":
        counters["warnings"] += 1

    elif severity == "critical":
        counters["critical"] += 1

    else:
        counters["not_checked"] += 1


def calculate_score(checks: dict) -> dict:
    """
    Calculate the SEC//SCAN security score.

    Scored checks:

        HTTPS                       20
        TLS                         20
        HSTS                        10
        Content Security Policy     10
        X-Content-Type-Options      10
        Referrer Policy              5
        Permissions Policy           5
        SPF                         10
        DMARC                       10

    Total score: 100

    DNSSEC and CAA are informational checks.
    They affect the findings summary but do not affect
    the numerical security score.
    """

    score = 0.0

    counters = {
        "passed": 0,
        "warnings": 0,
        "critical": 0,
        "not_checked": 0,
    }

    findings = []

    # ==================================================
    # HTTPS
    # ==================================================

    https = checks.get("https")

    if https and https.get("finding"):
        finding = https["finding"]

        findings.append(finding)

        severity = finding.get("severity")

        score += points_for_severity(
            "https",
            severity,
        )

        update_summary(
            severity,
            counters,
        )

    else:
        counters["not_checked"] += 1

    # ==================================================
    # TLS
    # ==================================================

    tls = checks.get("tls")

    if tls and tls.get("finding"):
        finding = tls["finding"]

        findings.append(finding)

        severity = finding.get("severity")

        score += points_for_severity(
            "tls",
            severity,
        )

        update_summary(
            severity,
            counters,
        )

    else:
        counters["not_checked"] += 1

    # ==================================================
    # SECURITY HEADERS
    # ==================================================

    headers = checks.get("headers")

    header_checks = {
        "hsts": [
            "HSTS",
            "Strict-Transport-Security",
        ],
        "csp": [
            "Content Security Policy",
            "Content-Security-Policy",
        ],
        "x_content_type_options": [
            "Content type protection",
            "X-Content-Type-Options",
        ],
        "referrer_policy": [
            "Referrer Policy",
            "Referrer-Policy",
        ],
        "permissions_policy": [
            "Permissions Policy",
            "Permissions-Policy",
        ],
    }

    if headers:
        header_findings = headers.get(
            "findings",
            [],
        )

        processed_headers = set()

        for finding in header_findings:
            title = finding.get(
                "title",
                "",
            )

            severity = finding.get(
                "severity",
            )

            matched_check = None

            for (
                check_name,
                title_variations,
            ) in header_checks.items():

                for variation in title_variations:
                    if variation.lower() in title.lower():
                        matched_check = check_name
                        break

                if matched_check:
                    break

            if matched_check is None:
                continue

            if matched_check in processed_headers:
                continue

            processed_headers.add(
                matched_check
            )

            findings.append(finding)

            score += points_for_severity(
                matched_check,
                severity,
            )

            update_summary(
                severity,
                counters,
            )

        # Missing expected header findings
        for check_name in header_checks:
            if check_name not in processed_headers:
                counters["not_checked"] += 1

    else:
        counters["not_checked"] += 5

    # ==================================================
    # SPF
    # ==================================================

    spf = checks.get("spf")

    if spf and spf.get("finding"):
        finding = spf["finding"]

        findings.append(finding)

        severity = finding.get("severity")

        score += points_for_severity(
            "spf",
            severity,
        )

        update_summary(
            severity,
            counters,
        )

    else:
        counters["not_checked"] += 1

    # ==================================================
    # DMARC
    # ==================================================

    dmarc = checks.get("dmarc")

    if dmarc and dmarc.get("finding"):
        finding = dmarc["finding"]

        findings.append(finding)

        severity = finding.get("severity")

        score += points_for_severity(
            "dmarc",
            severity,
        )

        update_summary(
            severity,
            counters,
        )

    else:
        counters["not_checked"] += 1

    # ==================================================
    # DNSSEC
    # INFORMATIONAL - NOT PART OF SCORE
    # ==================================================

    dnssec = checks.get("dnssec")

    if dnssec and dnssec.get("finding"):
        finding = dnssec["finding"]

        findings.append(finding)

        update_summary(
            finding.get("severity"),
            counters,
        )

    else:
        counters["not_checked"] += 1

    # ==================================================
    # CAA
    # INFORMATIONAL - NOT PART OF SCORE
    # ==================================================

    caa = checks.get("caa")

    if caa and caa.get("finding"):
        finding = caa["finding"]

        findings.append(finding)

        update_summary(
            finding.get("severity"),
            counters,
        )

    else:
        counters["not_checked"] += 1

    # ==================================================
    # SAFETY CLAMP
    # ==================================================

    score = max(
        0.0,
        min(score, 100.0),
    )

    if score.is_integer():
        score = int(score)

    # ==================================================
    # RETURN
    # ==================================================

    return {
        "score": score,

        "summary": {
            "critical": counters["critical"],
            "warnings": counters["warnings"],
            "passed": counters["passed"],
            "not_checked": counters["not_checked"],
        },

        "findings": findings,
    }