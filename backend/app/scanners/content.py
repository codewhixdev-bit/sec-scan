import re
from html.parser import HTMLParser
from urllib.parse import urlparse

from app.scanners.http_client import SafeHttpResponse

OUTDATED_JS_THRESHOLDS: dict[str, tuple[int, int, int]] = {
    "jquery": (3, 5, 0),
    "bootstrap": (4, 3, 1),
}


def _parse_semver(version_str: str) -> tuple[int, int, int] | None:
    match = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", version_str.strip())
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3) or 0))


def _detect_js_libraries(script_urls: list[str]) -> tuple[list[dict], list[dict]]:
    detected: list[dict] = []
    outdated: list[dict] = []
    seen: set[tuple[str, str]] = set()

    patterns = [
        ("jquery", re.compile(r"jquery[-/.@](\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
        ("bootstrap", re.compile(r"bootstrap[-/.@](\d+\.\d+(?:\.\d+)?)", re.IGNORECASE)),
    ]

    for url in script_urls:
        for lib_name, pat in patterns:
            m = pat.search(url)
            if not m:
                continue
            ver_str = m.group(1)
            key = (lib_name, ver_str)
            if key in seen:
                continue
            seen.add(key)

            parsed_ver = _parse_semver(ver_str)
            min_safe = OUTDATED_JS_THRESHOLDS[lib_name]
            is_outdated = bool(parsed_ver and parsed_ver < min_safe)
            entry = {
                "library": lib_name,
                "version": ver_str,
                "min_recommended": ".".join(str(x) for x in min_safe),
                "outdated": is_outdated,
                "url": url[:160],
            }
            detected.append(entry)
            if is_outdated:
                outdated.append(entry)

    return detected, outdated


class _AssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.mixed_assets: list[dict] = []
        self.external_scripts_total = 0
        self.external_scripts_missing_sri: list[str] = []
        self.external_styles_total = 0
        self.external_styles_missing_sri: list[str] = []
        self.all_script_urls: list[str] = []
        self.all_style_urls: list[str] = []
        self.meta_generators: list[str] = []
        self.has_webflow_attr = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): v or "" for k, v in attrs}
        tag = tag.lower()

        if "data-wf-domain" in attr_map or "data-wf-site" in attr_map:
            self.has_webflow_attr = True

        if tag == "meta" and attr_map.get("name", "").strip().lower() == "generator":
            gen = attr_map.get("content", "").strip()
            if gen:
                self.meta_generators.append(gen[:120])
            return

        url_attr = None
        if tag in ("script", "img", "iframe", "video", "audio", "source", "embed"):
            url_attr = "src"
        elif tag == "link":
            url_attr = "href"
        elif tag == "form":
            url_attr = "action"

        if not url_attr:
            return

        raw_url = attr_map.get(url_attr, "").strip()
        if not raw_url:
            return

        lower_url = raw_url.lower()
        if lower_url.startswith("http://"):
            self.mixed_assets.append({"tag": tag, "url": raw_url[:160]})

        if tag == "script":
            self.all_script_urls.append(raw_url)
            if lower_url.startswith(("https://", "//")):
                self.external_scripts_total += 1
                if not attr_map.get("integrity"):
                    self.external_scripts_missing_sri.append(raw_url[:160])
        elif tag == "link":
            rel = attr_map.get("rel", "").lower()
            if "stylesheet" in rel:
                self.all_style_urls.append(raw_url)
                if lower_url.startswith(("https://", "//")):
                    self.external_styles_total += 1
                    if not attr_map.get("integrity"):
                        self.external_styles_missing_sri.append(raw_url[:160])


def _detect_cms_frameworks(
    parser: _AssetParser, body_text: str
) -> list[str]:
    detected: list[str] = []
    all_urls = " ".join(parser.all_script_urls + parser.all_style_urls).lower()
    gen_text = " ".join(parser.meta_generators).lower()
    body_sample = body_text[:65536].lower()

    if "wp-content/" in all_urls or "wp-includes/" in all_urls or "wordpress" in gen_text:
        detected.append("WordPress")
    if "/_next/static/" in all_urls or "__next_data__" in body_sample or "next.js" in gen_text:
        detected.append("Next.js")
    if "/_nuxt/" in all_urls or "window.__nuxt__" in body_sample or "nuxt" in gen_text:
        detected.append("Nuxt")
    if "cdn.shopify.com" in all_urls or "shopify" in gen_text:
        detected.append("Shopify")
    if parser.has_webflow_attr or "website-files.com" in all_urls or "webflow" in gen_text:
        detected.append("Webflow")

    for gen in parser.meta_generators:
        if not any(known.lower() in gen.lower() for known in detected):
            detected.append(gen)

    return detected


def check_html_content(domain: str, https_response: SafeHttpResponse | None) -> dict:
    """
    Passively inspect the already-fetched HTTPS HTML document for:
    - Mixed content (http:// resources on an https:// page)
    - Missing Subresource Integrity (SRI) on third-party scripts/stylesheets
    - CMS/framework & outdated JS library fingerprinting
    """
    result = {
        "check": "content",
        "analyzed": False,
        "mixed_content_count": 0,
        "mixed_assets": [],
        "third_party_scripts": 0,
        "scripts_missing_sri": [],
        "third_party_styles": 0,
        "styles_missing_sri": [],
        "meta_generators": [],
        "frameworks": [],
        "js_libraries": [],
        "outdated_libraries": [],
    }

    if not https_response or "html" not in https_response.content_type.lower():
        return result

    parser = _AssetParser()
    try:
        parser.feed(https_response.body_text)
    except Exception:
        return result

    page_host = urlparse(https_response.url).hostname or domain

    def is_third_party(asset_url: str) -> bool:
        parsed = urlparse(asset_url if not asset_url.startswith("//") else f"https:{asset_url}")
        host = (parsed.hostname or "").lower()
        return bool(host and host != page_host and not host.endswith(f".{page_host}"))

    tp_scripts_missing = [u for u in parser.external_scripts_missing_sri if is_third_party(u)]
    tp_styles_missing = [u for u in parser.external_styles_missing_sri if is_third_party(u)]

    frameworks = _detect_cms_frameworks(parser, https_response.body_text)
    js_libs, outdated_libs = _detect_js_libraries(parser.all_script_urls)

    result["analyzed"] = True
    result["mixed_content_count"] = len(parser.mixed_assets)
    result["mixed_assets"] = parser.mixed_assets[:10]
    result["third_party_scripts"] = parser.external_scripts_total
    result["scripts_missing_sri"] = tp_scripts_missing[:10]
    result["third_party_styles"] = parser.external_styles_total
    result["styles_missing_sri"] = tp_styles_missing[:10]
    result["meta_generators"] = parser.meta_generators[:5]
    result["frameworks"] = frameworks
    result["js_libraries"] = js_libs
    result["outdated_libraries"] = outdated_libs
    return result
