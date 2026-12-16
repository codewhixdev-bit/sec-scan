import asyncio
from html.parser import HTMLParser
from urllib.parse import urlparse

from app.core.security import SSRFBlockedError, resolve_and_validate_host
from app.scanners.domain_intel import check_asn_info
from app.scanners.http_client import SafeHttpResponse

MAX_VENDORS_TO_RESOLVE = 12


class _SupplyChainParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.resources: list[dict] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): v or "" for k, v in attrs}
        tag = tag.lower()

        if tag == "script" and attr_map.get("src"):
            self.resources.append({
                "type": "script",
                "url": attr_map["src"].strip(),
                "has_sri": bool(attr_map.get("integrity")),
            })
        elif tag == "iframe" and attr_map.get("src"):
            self.resources.append({
                "type": "iframe",
                "url": attr_map["src"].strip(),
                "has_sri": True,  # SRI not applicable to iframes
            })
        elif tag == "link" and "stylesheet" in attr_map.get("rel", "").lower() and attr_map.get("href"):
            self.resources.append({
                "type": "stylesheet",
                "url": attr_map["href"].strip(),
                "has_sri": bool(attr_map.get("integrity")),
            })


def _extract_csp_external_origins(csp_header: str | None) -> list[dict]:
    if not csp_header:
        return []
    origins: list[dict] = []
    for directive in csp_header.split(";"):
        parts = directive.strip().split()
        if not parts:
            continue
        name = parts[0].lower()
        if name not in ("script-src", "connect-src", "frame-src"):
            continue
        for token in parts[1:]:
            clean = token.strip("'\"")
            if clean.startswith(("https://", "http://")):
                parsed = urlparse(clean)
                if parsed.hostname:
                    origins.append({"type": f"csp:{name}", "host": parsed.hostname.lower()})
    return origins


def compute_supply_chain_trust_score(vendors: list[dict]) -> int:
    """Compute 0-100 Third-Party Trust Score from vendor fan-out, missing SRI, and iframes."""
    if not vendors:
        return 100

    score = 100
    total_missing_sri = sum(v.get("missing_sri_count", 0) for v in vendors)
    iframe_vendors = sum(1 for v in vendors if "iframe" in v.get("types", []))

    score -= min(48, total_missing_sri * 12)
    score -= min(24, iframe_vendors * 8)
    if len(vendors) > 6:
        score -= min(18, (len(vendors) - 6) * 3)

    return max(0, min(100, score))


async def check_supply_chain(
    domain: str,
    https_response: SafeHttpResponse | None,
) -> dict:
    """
    Analyze third-party supply-chain blast radius across HTML scripts, stylesheets,
    iframes, and CSP script-src/connect-src origins, resolving vendor ASNs via Cymru DNS.
    """
    result = {
        "check": "supply_chain",
        "trust_score": 100,
        "vendor_count": 0,
        "missing_sri_total": 0,
        "vendors": [],
    }

    if not https_response:
        return result

    page_host = (urlparse(https_response.url).hostname or domain).lower()

    def is_third_party_host(host: str) -> bool:
        return bool(host and host != page_host and not host.endswith(f".{page_host}"))

    vendor_map: dict[str, dict] = {}

    if "html" in https_response.content_type.lower() and https_response.body_text:
        parser = _SupplyChainParser()
        try:
            parser.feed(https_response.body_text)
        except Exception:
            pass

        for item in parser.resources:
            raw_url = item["url"]
            norm_url = f"https:{raw_url}" if raw_url.startswith("//") else raw_url
            parsed = urlparse(norm_url)
            host = (parsed.hostname or "").lower()
            if not is_third_party_host(host):
                continue

            entry = vendor_map.setdefault(
                host,
                {
                    "host": host,
                    "origin": f"{parsed.scheme or 'https'}://{host}",
                    "types": set(),
                    "resource_count": 0,
                    "missing_sri_count": 0,
                },
            )
            entry["types"].add(item["type"])
            entry["resource_count"] += 1
            if item["type"] in ("script", "stylesheet") and not item["has_sri"]:
                entry["missing_sri_count"] += 1

    for csp_item in _extract_csp_external_origins(
        https_response.headers.get("content-security-policy")
    ):
        host = csp_item["host"]
        if not is_third_party_host(host):
            continue
        entry = vendor_map.setdefault(
            host,
            {
                "host": host,
                "origin": f"https://{host}",
                "types": set(),
                "resource_count": 0,
                "missing_sri_count": 0,
            },
        )
        entry["types"].add(csp_item["type"])

    target_hosts = list(vendor_map.keys())[:MAX_VENDORS_TO_RESOLVE]

    async def _resolve_vendor_asn(host: str) -> tuple[str, dict]:
        try:
            res = await asyncio.wait_for(resolve_and_validate_host(host), timeout=2.5)
            asn_info = await asyncio.wait_for(check_asn_info(res), timeout=2.5)
            return host, {
                "asn": asn_info.get("asn"),
                "org_name": asn_info.get("org_name"),
                "country_code": asn_info.get("country_code"),
            }
        except (SSRFBlockedError, ValueError, asyncio.TimeoutError, Exception):
            return host, {"asn": None, "org_name": None, "country_code": None}

    asn_results = dict(await asyncio.gather(*[_resolve_vendor_asn(h) for h in target_hosts]))

    vendors_out: list[dict] = []
    for host in sorted(vendor_map.keys()):
        raw_entry = vendor_map[host]
        asn_meta = asn_results.get(host, {})
        types_list = sorted(raw_entry["types"])
        missing_sri = raw_entry["missing_sri_count"]

        risk_level = "LOW"
        if missing_sri > 0 or "iframe" in types_list:
            risk_level = "ELEVATED"

        vendors_out.append({
            "origin": raw_entry["origin"],
            "host": host,
            "types": types_list,
            "resource_count": raw_entry["resource_count"],
            "missing_sri_count": missing_sri,
            "asn": asn_meta.get("asn"),
            "org_name": asn_meta.get("org_name"),
            "country_code": asn_meta.get("country_code"),
            "risk_level": risk_level,
        })

    trust_score = compute_supply_chain_trust_score(vendors_out)
    result["trust_score"] = trust_score
    result["vendor_count"] = len(vendors_out)
    result["missing_sri_total"] = sum(v["missing_sri_count"] for v in vendors_out)
    result["vendors"] = vendors_out
    return result
