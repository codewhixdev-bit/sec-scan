COMPLIANCE_FRAMEWORKS = {
    "owasp": {
        "id": "owasp",
        "label": "OWASP Top 10",
        "controls": ["OWASP-A02", "OWASP-A05", "OWASP-A06"],
    },
    "pci_dss": {
        "id": "pci_dss",
        "label": "PCI-DSS v4.0",
        "controls": ["PCI-DSS-4.2", "PCI-DSS-6.4"],
    },
    "soc2": {
        "id": "soc2",
        "label": "SOC2 Baseline",
        "controls": ["SOC2-CC6.1", "SOC2-CC6.6", "SOC2-CC7.1"],
    },
}

FINDING_COMPLIANCE_MAP: dict[str, list[str]] = {
    "https": ["OWASP-A02", "PCI-DSS-4.2", "SOC2-CC6.1"],
    "tls": ["OWASP-A02", "PCI-DSS-4.2", "SOC2-CC6.1"],
    "http3": ["OWASP-A02", "PCI-DSS-4.2"],
    "hsts": ["OWASP-A02", "OWASP-A05", "PCI-DSS-4.2", "SOC2-CC6.1"],
    "csp": ["OWASP-A05", "PCI-DSS-6.4", "SOC2-CC6.6"],
    "x_content_type_options": ["OWASP-A05", "PCI-DSS-6.4"],
    "clickjacking": ["OWASP-A05", "PCI-DSS-6.4", "SOC2-CC6.6"],
    "referrer_policy": ["OWASP-A05", "SOC2-CC6.1"],
    "permissions_policy": ["OWASP-A05", "PCI-DSS-6.4"],
    "cross_origin": ["OWASP-A05", "PCI-DSS-6.4"],
    "cookies": ["OWASP-A02", "OWASP-A05", "SOC2-CC6.1"],
    "info_disclosure": ["OWASP-A05", "SOC2-CC7.1"],
    "cors_audit": ["OWASP-A05", "PCI-DSS-6.4", "SOC2-CC6.1"],
    "spf": ["OWASP-A05", "SOC2-CC6.6"],
    "dmarc": ["OWASP-A05", "SOC2-CC6.6"],
    "dkim": ["OWASP-A02", "OWASP-A05", "SOC2-CC6.6"],
    "email_spoofing_matrix": ["OWASP-A05", "SOC2-CC6.6"],
    "email_transport": ["OWASP-A02", "SOC2-CC6.1"],
    "dnssec": ["OWASP-A02", "SOC2-CC6.1"],
    "caa": ["OWASP-A05", "PCI-DSS-4.2"],
    "ns_redundancy": ["SOC2-CC6.6", "SOC2-CC7.1"],
    "subdomain_takeover": ["OWASP-A05", "SOC2-CC6.6", "SOC2-CC7.1"],
    "ct_logs": ["SOC2-CC6.6", "SOC2-CC7.1"],
    "asn_intel": ["SOC2-CC6.6"],
    "exposed_files": ["OWASP-A05", "SOC2-CC6.1", "SOC2-CC7.1"],
    "exposed_api_specs": ["OWASP-A05", "SOC2-CC6.1"],
    "mixed_content": ["OWASP-A02", "PCI-DSS-4.2", "PCI-DSS-6.4"],
    "sri": ["OWASP-A06", "PCI-DSS-6.4", "SOC2-CC7.1"],
    "tech_stack": ["OWASP-A06", "PCI-DSS-6.4", "SOC2-CC7.1"],
    "supply_chain": ["OWASP-A06", "PCI-DSS-6.4", "SOC2-CC6.6"],
    "js_bundle_secrets": ["OWASP-A02", "OWASP-A05", "SOC2-CC6.1"],
    "security_txt": ["SOC2-CC7.1"],
    "well_known_discovery": ["OWASP-A05", "SOC2-CC7.1"],
}


def get_finding_compliance(finding_id: str | None) -> list[str]:
    if not finding_id:
        return ["OWASP-A05"]
    return list(FINDING_COMPLIANCE_MAP.get(finding_id, ["OWASP-A05"]))


def build_compliance_summary(findings: list[dict]) -> dict:
    """Aggregate pass/fail percentages across OWASP Top 10, PCI-DSS v4.0, and SOC2 Baseline."""
    summary: dict[str, dict] = {}

    for fw_id, fw_meta in COMPLIANCE_FRAMEWORKS.items():
        controls_set = set(fw_meta["controls"])
        passed = 0
        failed = 0

        for f in findings:
            f_controls = set(f.get("compliance") or [])
            if not (f_controls & controls_set):
                continue
            if f.get("severity") in ("critical", "warning"):
                failed += 1
            else:
                passed += 1

        total = passed + failed
        pct = round((passed / total) * 100) if total > 0 else 100
        summary[fw_id] = {
            "id": fw_id,
            "label": fw_meta["label"],
            "controls": fw_meta["controls"],
            "passed": passed,
            "failed": failed,
            "total": total,
            "percentage": pct,
        }

    return summary
