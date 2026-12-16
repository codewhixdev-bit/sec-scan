import asyncio
from datetime import datetime, timezone
import json
import re

import httpx

from app.core.security import DomainResolution, SSRFBlockedError
from app.scanners.http_client import safe_fetch

SENSITIVE_ROBOTS_TOKENS = (
    "/admin",
    "/wp-admin",
    "/backup",
    "/.git",
    "/.env",
    "/config",
    "/private",
    "/internal",
    "/phpinfo",
)


def _is_git_head_exposed(status: int, content_type: str, body: str) -> bool:
    if status != 200 or "html" in content_type.lower():
        return False
    stripped = body.strip()
    return stripped.startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}", stripped))


def _is_env_exposed(status: int, content_type: str, body: str) -> bool:
    if status != 200 or "html" in content_type.lower():
        return False
    lines = [
        ln.strip()
        for ln in body.splitlines()[:25]
        if ln.strip() and not ln.strip().startswith("#")
    ]
    env_matches = sum(1 for ln in lines if re.match(r"^[A-Z][A-Z0-9_]{1,40}\s*=", ln))
    return env_matches >= 2


def _is_valid_security_txt(status: int, content_type: str, body: str) -> bool:
    if status != 200 or "html" in content_type.lower():
        return False
    return "contact:" in body.lower()


def parse_security_txt(status: int, content_type: str, body: str) -> dict:
    """
    Parse RFC 9116 security.txt fields (Contact, Expires, Encryption, Canonical)
    and check whether Expires is missing, expired, or expiring within 14 days.
    """
    info = {
        "present": False,
        "contacts": [],
        "expires": None,
        "days_until_expiry": None,
        "expired": False,
        "expiring_soon": False,
        "encryption": [],
        "canonical": [],
    }
    if not _is_valid_security_txt(status, content_type, body):
        return info

    info["present"] = True
    for raw_line in body.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        field, value = line.split(":", 1)
        fkey = field.strip().lower()
        fval = value.strip()
        if not fval:
            continue
        if fkey == "contact":
            info["contacts"].append(fval)
        elif fkey == "expires" and info["expires"] is None:
            info["expires"] = fval
            try:
                exp_dt = datetime.fromisoformat(fval.replace("Z", "+00:00"))
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                secs = (exp_dt - datetime.now(timezone.utc)).total_seconds()
                days = int(secs // 86400) if secs > 0 else 0
                info["days_until_expiry"] = days
                info["expired"] = secs <= 0
                info["expiring_soon"] = 0 < secs <= (14 * 86400)
            except ValueError:
                pass
        elif fkey == "encryption":
            info["encryption"].append(fval)
        elif fkey == "canonical":
            info["canonical"].append(fval)

    return info


def _is_ds_store_exposed(status: int, content_type: str, body: str) -> bool:
    if status != 200 or "html" in content_type.lower():
        return False
    return body.startswith("\x00\x00\x00\x01Bud1") or (
        len(body) >= 8 and body[4:8] == "Bud1" and "\x00\x00\x00\x01" in body[:4]
    )


def _is_valid_sitemap_xml(status: int, content_type: str, body: str) -> bool:
    if status != 200:
        return False
    ct = content_type.lower()
    if "html" in ct and "xml" not in ct:
        return False
    low = body[:2048].lower()
    return "<urlset" in low or "<sitemapindex" in low


def _is_change_password_present(
    status: int, content_type: str, body: str, redirect_chain: list[dict]
) -> bool:
    if redirect_chain:
        final_target = redirect_chain[-1].get("to", "").lower()
        if any(tok in final_target for tok in ("password", "account", "settings", "auth")):
            return True
    if status in (301, 302, 303, 307, 308):
        return True
    if status == 200:
        low = body[:4096].lower()
        if "html" in content_type.lower() and (
            "change password" in low or 'type="password"' in low or "type='password'" in low
        ):
            return True
    return False


def _is_api_spec_exposed(status: int, content_type: str, body: str) -> bool:
    """Detect exposed OpenAPI / Swagger JSON/YAML schemas while filtering HTML SPA fallbacks."""
    if status != 200:
        return False
    ct = content_type.lower()
    if "html" in ct:
        return False
    stripped = body.strip()
    if not stripped or stripped.startswith("<"):
        return False

    try:
        data = json.loads(stripped)
        if isinstance(data, dict) and any(
            key in data for key in ("openapi", "swagger", "swaggerVersion", "paths")
        ):
            return True
    except Exception:
        low = stripped[:512].lower()
        if low.startswith(("openapi:", "swagger:")):
            return True

    return False


async def _fetch_path(
    domain: str,
    path: str,
    client: httpx.AsyncClient,
    initial_resolution: DomainResolution | None = None,
) -> tuple[int, str, str, list[dict]]:
    try:
        resp = await safe_fetch(
            f"https://{domain}{path}",
            client,
            max_redirects=3,
            max_body_bytes=32 * 1024,
            initial_resolution=initial_resolution,
        )
        return resp.status_code, resp.content_type, resp.body_text, resp.redirect_chain
    except (httpx.RequestError, SSRFBlockedError, ValueError):
        return 0, "", "", []


async def check_exposure(
    domain: str,
    client: httpx.AsyncClient | None = None,
    initial_resolution: DomainResolution | None = None,
) -> dict:
    """
    Passively check well-known endpoints and sensitive public file exposures:
    - /.well-known/security.txt
    - /.well-known/change-password
    - /.git/HEAD
    - /.env
    - /.DS_Store
    - /robots.txt
    - /sitemap.xml
    """
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=5.0)

    try:
        (
            sec_txt,
            chg_pwd,
            git_head,
            env_file,
            ds_store,
            robots,
            sitemap,
            openapi_spec,
            swagger_spec,
            v1_apidocs,
        ) = await asyncio.gather(
            _fetch_path(domain, "/.well-known/security.txt", client, initial_resolution),
            _fetch_path(domain, "/.well-known/change-password", client, initial_resolution),
            _fetch_path(domain, "/.git/HEAD", client, initial_resolution),
            _fetch_path(domain, "/.env", client, initial_resolution),
            _fetch_path(domain, "/.DS_Store", client, initial_resolution),
            _fetch_path(domain, "/robots.txt", client, initial_resolution),
            _fetch_path(domain, "/sitemap.xml", client, initial_resolution),
            _fetch_path(domain, "/openapi.json", client, initial_resolution),
            _fetch_path(domain, "/swagger.json", client, initial_resolution),
            _fetch_path(domain, "/v1/api-docs", client, initial_resolution),
        )

        security_txt_info = parse_security_txt(*sec_txt[:3])
        security_txt_present = security_txt_info["present"]
        change_password_present = _is_change_password_present(*chg_pwd)
        git_exposed = _is_git_head_exposed(*git_head[:3])
        env_exposed = _is_env_exposed(*env_file[:3])
        ds_store_exposed = _is_ds_store_exposed(*ds_store[:3])
        sitemap_present = _is_valid_sitemap_xml(*sitemap[:3])

        exposed_api_specs: list[str] = []
        for spec_path, spec_resp in (
            ("/openapi.json", openapi_spec),
            ("/swagger.json", swagger_spec),
            ("/v1/api-docs", v1_apidocs),
        ):
            if _is_api_spec_exposed(*spec_resp[:3]):
                exposed_api_specs.append(spec_path)

        robots_present = robots[0] == 200 and "html" not in robots[1].lower()
        interesting_disallow: list[str] = []
        if robots_present:
            for line in robots[2].splitlines():
                low = line.strip().lower()
                if low.startswith("disallow:"):
                    path_val = line.split(":", 1)[1].strip()
                    if any(tok in path_val.lower() for tok in SENSITIVE_ROBOTS_TOKENS):
                        interesting_disallow.append(path_val)

        return {
            "check": "exposure",
            "security_txt_present": security_txt_present,
            "security_txt": security_txt_info,
            "change_password_present": change_password_present,
            "git_exposed": git_exposed,
            "env_exposed": env_exposed,
            "ds_store_exposed": ds_store_exposed,
            "robots_present": robots_present,
            "robots_sensitive_paths": interesting_disallow[:10],
            "sitemap_present": sitemap_present,
            "exposed_api_specs": exposed_api_specs,
        }
    finally:
        if owns_client:
            await client.aclose()
