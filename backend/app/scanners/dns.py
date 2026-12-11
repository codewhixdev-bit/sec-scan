import asyncio
import base64
import re

import dns.asyncresolver
import dns.resolver

COMMON_DKIM_SELECTORS = [
    "google",
    "default",
    "selector1",
    "selector2",
    "k1",
    "s1",
    "mail",
]


async def _get_txt_records(domain: str) -> list[str]:
    """Return all TXT records published for a domain asynchronously."""
    resolver = dns.asyncresolver.Resolver()
    answers = await resolver.resolve(domain, "TXT", lifetime=5)
    records = []
    for answer in answers:
        record = b"".join(answer.strings).decode("utf-8", errors="replace")
        records.append(record)
    return records


def _count_spf_lookups(record: str) -> int:
    """
    Estimate RFC 7208 DNS lookup count for SPF mechanisms.
    Mechanisms consuming a DNS lookup: include, a, mx, ptr, exists, redirect.
    """
    tokens = record.lower().split()
    count = 0
    for token in tokens[1:]:
        clean = token.lstrip("+-~?")
        if (
            clean.startswith("include:")
            or clean == "a"
            or clean.startswith("a:")
            or clean.startswith("a/")
            or clean == "mx"
            or clean.startswith("mx:")
            or clean.startswith("mx/")
            or clean == "ptr"
            or clean.startswith("ptr:")
            or clean.startswith("exists:")
            or clean.startswith("redirect=")
        ):
            count += 1
    return count


async def check_mx(domain: str) -> dict:
    """Check MX records to determine if the domain handles email."""
    resolver = dns.asyncresolver.Resolver()
    try:
        answers = await resolver.resolve(domain, "MX", lifetime=5)
        records = sorted(
            [f"{ans.preference} {ans.exchange.to_text()}" for ans in answers]
        )
        return {
            "check": "mx",
            "has_mx": len(records) > 0,
            "records": records,
            "error": None,
        }
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return {"check": "mx", "has_mx": False, "records": [], "error": None}
    except Exception as exc:
        return {"check": "mx", "has_mx": False, "records": [], "error": str(exc)}


async def check_spf(domain: str) -> dict:
    """Check SPF configuration including policy strength and DNS lookup count."""
    try:
        records = await _get_txt_records(domain)
        spf_records = [r for r in records if r.lower().startswith("v=spf1")]

        if not spf_records:
            return {
                "check": "spf",
                "present": False,
                "valid": False,
                "multiple": False,
                "records": [],
                "policy": None,
                "lookup_count": 0,
                "error": "No SPF record found",
            }

        if len(spf_records) > 1:
            return {
                "check": "spf",
                "present": True,
                "valid": False,
                "multiple": True,
                "records": spf_records,
                "policy": None,
                "lookup_count": 0,
                "error": "Multiple SPF records found",
            }

        record = spf_records[0]
        lower = record.lower()
        policy = None
        if "-all" in lower:
            policy = "hardfail"
        elif "~all" in lower:
            policy = "softfail"
        elif "?all" in lower:
            policy = "neutral"
        elif "+all" in lower:
            policy = "pass"

        lookup_count = _count_spf_lookups(record)

        return {
            "check": "spf",
            "present": True,
            "valid": True,
            "multiple": False,
            "records": spf_records,
            "policy": policy,
            "lookup_count": lookup_count,
            "error": None,
        }

    except dns.resolver.NXDOMAIN:
        return {
            "check": "spf",
            "present": False,
            "valid": False,
            "multiple": False,
            "records": [],
            "policy": None,
            "lookup_count": 0,
            "error": "Domain does not exist",
        }
    except dns.resolver.NoAnswer:
        return {
            "check": "spf",
            "present": False,
            "valid": False,
            "multiple": False,
            "records": [],
            "policy": None,
            "lookup_count": 0,
            "error": "No TXT records found",
        }
    except dns.resolver.LifetimeTimeout:
        return {
            "check": "spf",
            "present": False,
            "valid": False,
            "multiple": False,
            "records": [],
            "policy": None,
            "lookup_count": 0,
            "error": "DNS lookup timed out",
        }
    except Exception as exc:
        return {
            "check": "spf",
            "present": False,
            "valid": False,
            "multiple": False,
            "records": [],
            "policy": None,
            "lookup_count": 0,
            "error": str(exc),
        }


async def check_dmarc(domain: str) -> dict:
    """Check DMARC configuration including p, sp, pct, and reporting URIs."""
    dmarc_domain = f"_dmarc.{domain}"
    try:
        records = await _get_txt_records(dmarc_domain)
        dmarc_records = [r for r in records if r.lower().startswith("v=dmarc1")]

        if not dmarc_records:
            return {
                "check": "dmarc",
                "present": False,
                "valid": False,
                "records": [],
                "policy": None,
                "subdomain_policy": None,
                "pct": 100,
                "rua": [],
                "error": "No DMARC record found",
            }

        if len(dmarc_records) > 1:
            return {
                "check": "dmarc",
                "present": True,
                "valid": False,
                "records": dmarc_records,
                "policy": None,
                "subdomain_policy": None,
                "pct": 100,
                "rua": [],
                "error": "Multiple DMARC records found",
            }

        record = dmarc_records[0]
        policy = None
        sp = None
        pct = 100
        rua: list[str] = []

        for part in [p.strip() for p in record.split(";") if p.strip()]:
            low = part.lower()
            if low.startswith("p="):
                policy = low[2:].strip()
            elif low.startswith("sp="):
                sp = low[3:].strip()
            elif low.startswith("pct="):
                m = re.match(r"pct\s*=\s*(\d+)", low)
                if m:
                    pct = int(m.group(1))
            elif low.startswith("rua="):
                rua = [u.strip() for u in part[4:].split(",") if u.strip()]

        valid_policy = policy in {"none", "quarantine", "reject"}
        if not valid_policy:
            return {
                "check": "dmarc",
                "present": True,
                "valid": False,
                "records": dmarc_records,
                "policy": policy,
                "subdomain_policy": sp,
                "pct": pct,
                "rua": rua,
                "error": "Invalid or missing DMARC policy",
            }

        return {
            "check": "dmarc",
            "present": True,
            "valid": True,
            "records": dmarc_records,
            "policy": policy,
            "subdomain_policy": sp,
            "pct": pct,
            "rua": rua,
            "error": None,
        }

    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
        return {
            "check": "dmarc",
            "present": False,
            "valid": False,
            "records": [],
            "policy": None,
            "subdomain_policy": None,
            "pct": 100,
            "rua": [],
            "error": "No DMARC record found",
        }
    except dns.resolver.LifetimeTimeout:
        return {
            "check": "dmarc",
            "present": False,
            "valid": False,
            "records": [],
            "policy": None,
            "subdomain_policy": None,
            "pct": 100,
            "rua": [],
            "error": "DNS lookup timed out",
        }
    except Exception as exc:
        return {
            "check": "dmarc",
            "present": False,
            "valid": False,
            "records": [],
            "policy": None,
            "subdomain_policy": None,
            "pct": 100,
            "rua": [],
            "error": str(exc),
        }


async def check_email_transport_security(domain: str) -> dict:
    """Check MTA-STS, TLS-RPT, and BIMI DNS records."""
    mta_sts_present = False
    mta_sts_record = None
    tls_rpt_present = False
    tls_rpt_record = None
    bimi_present = False
    bimi_record = None

    try:
        records = await _get_txt_records(f"_mta-sts.{domain}")
        matches = [r for r in records if r.lower().startswith("v=stsv1")]
        if matches:
            mta_sts_present = True
            mta_sts_record = matches[0]
    except Exception:
        pass

    try:
        records = await _get_txt_records(f"_smtp._tls.{domain}")
        matches = [r for r in records if r.lower().startswith("v=tlsrptv1")]
        if matches:
            tls_rpt_present = True
            tls_rpt_record = matches[0]
    except Exception:
        pass

    try:
        records = await _get_txt_records(f"default._bimi.{domain}")
        matches = [r for r in records if r.lower().startswith("v=bimi1")]
        if matches:
            bimi_present = True
            bimi_record = matches[0]
    except Exception:
        pass

    return {
        "check": "email_transport",
        "mta_sts_present": mta_sts_present,
        "mta_sts_record": mta_sts_record,
        "tls_rpt_present": tls_rpt_present,
        "tls_rpt_record": tls_rpt_record,
        "bimi_present": bimi_present,
        "bimi_record": bimi_record,
    }


def _estimate_dkim_key_bits(key_type: str, public_key_b64: str) -> int | None:
    """Estimate DKIM key bit length from base64-encoded SubjectPublicKeyInfo."""
    if not public_key_b64:
        return None
    try:
        padded = public_key_b64 + "=" * (-len(public_key_b64) % 4)
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return None

    if key_type == "ed25519":
        return 256 if len(raw) >= 32 else None

    # RSA DER SubjectPublicKeyInfo wraps modulus + ~30-38 bytes of ASN.1 overhead
    byte_len = len(raw)
    if byte_len >= 512:
        return 4096
    if byte_len >= 260:
        return 2048
    if byte_len >= 130:
        return 1024
    if byte_len >= 64:
        return 512
    return None


def _parse_dkim_record(selector: str, record: str) -> dict | None:
    tags: dict[str, str] = {}
    for part in record.split(";"):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = v.strip()

    if "p" not in tags and tags.get("v", "").lower() != "dkim1":
        return None

    key_type = tags.get("k", "rsa").lower() or "rsa"
    pub_key = re.sub(r"\s+", "", tags.get("p", ""))
    key_present = len(pub_key) > 0
    key_bits = _estimate_dkim_key_bits(key_type, pub_key) if key_present else None

    return {
        "selector": selector,
        "key_type": key_type,
        "public_key_present": key_present,
        "key_bits": key_bits,
        "record": record,
    }


async def check_dkim(domain: str) -> dict:
    """Concurrently probe common DKIM selectors for {selector}._domainkey.{domain}."""
    resolver = dns.asyncresolver.Resolver()

    async def _lookup_selector(sel: str) -> dict | None:
        fqdn = f"{sel}._domainkey.{domain}"
        try:
            answers = await resolver.resolve(fqdn, "TXT", lifetime=4)
            for ans in answers:
                txt = b"".join(ans.strings).decode("utf-8", errors="replace")
                parsed = _parse_dkim_record(sel, txt)
                if parsed is not None:
                    return parsed
        except Exception:
            return None
        return None

    results = await asyncio.gather(*[_lookup_selector(s) for s in COMMON_DKIM_SELECTORS])
    discovered = [item for item in results if item is not None]
    active = [item for item in discovered if item.get("public_key_present")]

    return {
        "check": "dkim",
        "selectors_checked": COMMON_DKIM_SELECTORS,
        "discovered": discovered,
        "active_selectors": [item["selector"] for item in active],
    }
