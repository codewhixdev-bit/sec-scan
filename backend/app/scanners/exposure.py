import asyncio
import re

import httpx

from app.core.security import SSRFBlockedError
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
    if status != 200:
        return False
    if "html" in content_type.lower():
        return False
    stripped = body.strip()
    return stripped.startswith("ref: refs/") or bool(re.fullmatch(r"[0-9a-f]{40}", stripped))


def _is_env_exposed(status: int, content_type: str, body: str) -> bool:
    if status != 200:
        return False
    if "html" in content_type.lower():
        return False
    lines = [ln.strip() for ln in body.splitlines()[:25] if ln.strip() and not ln.strip().startswith("#")]
    env_matches = sum(1 for ln in lines if re.match(r"^[A-Z][A-Z0-9_]{1,40}\s*=", ln))
    return env_matches >= 2


def _is_valid_security_txt(status: int, content_type: str, body: str) -> bool:
    if status != 200:
        return False
    if "html" in content_type.lower():
        return False
    return "contact:" in body.lower()


async def _fetch_path(domain: str, path: str, client: httpx.AsyncClient) -> tuple[int, str, str]:
    try:
        resp = await safe_fetch(
            f"https://{domain}{path}",
            client,
            max_redirects=3,
            max_body_bytes=32 * 1024,
        )
        return resp.status_code, resp.content_type, resp.body_text
    except (httpx.RequestError, SSRFBlockedError, ValueError):
        return 0, "", ""


async def check_exposure(domain: str, client: httpx.AsyncClient | None = None) -> dict:
    """
    Passively check well-known endpoints and sensitive public file exposures:
    - /.well-known/security.txt
    - /.git/HEAD
    - /.env
    - /robots.txt
    """
    owns_client = client is None
    if owns_client:
        client = httpx.AsyncClient(timeout=5.0)

    try:
        sec_txt, git_head, env_file, robots = await asyncio.gather(
            _fetch_path(domain, "/.well-known/security.txt", client),
            _fetch_path(domain, "/.git/HEAD", client),
            _fetch_path(domain, "/.env", client),
            _fetch_path(domain, "/robots.txt", client),
        )

        security_txt_present = _is_valid_security_txt(*sec_txt)
        git_exposed = _is_git_head_exposed(*git_head)
        env_exposed = _is_env_exposed(*env_file)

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
            "git_exposed": git_exposed,
            "env_exposed": env_exposed,
            "robots_present": robots_present,
            "robots_sensitive_paths": interesting_disallow[:10],
        }
    finally:
        if owns_client:
            await client.aclose()
