from html.parser import HTMLParser
from urllib.parse import urlparse

from app.scanners.http_client import SafeHttpResponse


class _AssetParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.mixed_assets: list[dict] = []
        self.external_scripts_total = 0
        self.external_scripts_missing_sri: list[str] = []
        self.external_styles_total = 0
        self.external_styles_missing_sri: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): v or "" for k, v in attrs}
        tag = tag.lower()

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

        # SRI check for cross-origin scripts and stylesheets
        if tag == "script" and lower_url.startswith(("https://", "//")):
            self.external_scripts_total += 1
            if not attr_map.get("integrity"):
                self.external_scripts_missing_sri.append(raw_url[:160])
        elif tag == "link":
            rel = attr_map.get("rel", "").lower()
            if "stylesheet" in rel and lower_url.startswith(("https://", "//")):
                self.external_styles_total += 1
                if not attr_map.get("integrity"):
                    self.external_styles_missing_sri.append(raw_url[:160])


def check_html_content(domain: str, https_response: SafeHttpResponse | None) -> dict:
    """
    Passively inspect the already-fetched HTTPS HTML document for:
    - Mixed content (http:// resources on an https:// page)
    - Missing Subresource Integrity (SRI) on third-party scripts/stylesheets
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

    result["analyzed"] = True
    result["mixed_content_count"] = len(parser.mixed_assets)
    result["mixed_assets"] = parser.mixed_assets[:10]
    result["third_party_scripts"] = parser.external_scripts_total
    result["scripts_missing_sri"] = tp_scripts_missing[:10]
    result["third_party_styles"] = parser.external_styles_total
    result["styles_missing_sri"] = tp_styles_missing[:10]
    return result
