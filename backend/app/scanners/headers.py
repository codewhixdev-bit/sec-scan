import httpx


SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
]


def check_headers(domain: str) -> dict:
    """
    Check important HTTP security headers.

    Returns:
        check
        available
        status_code
        final_url
        headers
        error
    """

    result = {
        "check": "headers",
        "available": False,
        "status_code": None,
        "final_url": None,
        "headers": {},
        "error": None,
    }

    try:
        response = httpx.get(
            f"https://{domain}",
            follow_redirects=True,
            timeout=10.0,
        )

        result["available"] = True
        result["status_code"] = response.status_code
        result["final_url"] = str(response.url)

        for header_name in SECURITY_HEADERS:
            value = response.headers.get(header_name)

            result["headers"][header_name] = {
                "present": value is not None,
                "value": value,
            }

    except httpx.TimeoutException:
        result["error"] = "Connection timed out while retrieving HTTP headers."

    except httpx.ConnectError:
        result["error"] = "Could not connect to the website over HTTPS."

    except httpx.HTTPError as error:
        result["error"] = f"HTTP request failed: {error}"

    except Exception as error:
        result["error"] = f"Unexpected error: {error}"

    return result