from app.scanners.https import check_https
from app.scanners.tls import check_tls
from app.scanners.headers import check_headers
from app.scanners.dns import check_spf, check_dmarc
from app.scanners.dns_security import check_dnssec, check_caa

from app.findings.https import interpret_https
from app.findings.tls import interpret_tls
from app.findings.headers import interpret_headers
from app.findings.dns import interpret_spf, interpret_dmarc
from app.findings.dns_security import interpret_dnssec, interpret_caa

from app.scoring.score import calculate_score


def run_scan(domain: str) -> dict:
    """
    Run all SEC//SCAN security checks and return
    a normalized scan result for the API and frontend.
    """

    # --------------------------------------------------
    # Run scanners
    # --------------------------------------------------

    https_result = check_https(domain)
    tls_result = check_tls(domain)
    headers_result = check_headers(domain)

    spf_result = check_spf(domain)
    dmarc_result = check_dmarc(domain)

    dnssec_result = check_dnssec(domain)
    caa_result = check_caa(domain)

    # --------------------------------------------------
    # Interpret results
    # --------------------------------------------------

    https_finding = interpret_https(https_result)
    tls_finding = interpret_tls(tls_result)
    headers_findings = interpret_headers(headers_result)

    spf_finding = interpret_spf(spf_result)
    dmarc_finding = interpret_dmarc(dmarc_result)

    dnssec_finding = interpret_dnssec(dnssec_result)
    caa_finding = interpret_caa(caa_result)

    # --------------------------------------------------
    # Build normalized checks
    # --------------------------------------------------

    checks = {
        "https": {
            "result": https_result,
            "finding": https_finding,
        },

        "tls": {
            "result": tls_result,
            "finding": tls_finding,
        },

        "headers": {
            "result": headers_result,
            "findings": headers_findings,
        },

        "spf": {
            "result": spf_result,
            "finding": spf_finding,
        },

        "dmarc": {
            "result": dmarc_result,
            "finding": dmarc_finding,
        },

        "dnssec": {
            "result": dnssec_result,
            "finding": dnssec_finding,
        },

        "caa": {
            "result": caa_result,
            "finding": caa_finding,
        },
    }

    # --------------------------------------------------
    # Calculate score
    # --------------------------------------------------

    scoring = calculate_score(checks)

    # --------------------------------------------------
    # Return API-ready result
    # --------------------------------------------------

    return {
        "domain": domain,
        "status": "completed",
        "score": scoring["score"],
        "summary": scoring["summary"],
        "findings": scoring["findings"],
        "checks": checks,
    }