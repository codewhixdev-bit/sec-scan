import httpx


def check_https(domain: str) -> dict:
    result = {
        "check": "https",
        "https_available": False,
        "http_available": False,
        "http_redirects_to_https": False,
        "https_status_code": None,
        "http_status_code": None,
        "https_final_url": None,
        "http_final_url": None,
    }

    # Check HTTPS
    try:
        https_response = httpx.get(
            f"https://{domain}",
            follow_redirects=True,
            timeout=10.0,
        )

        result["https_available"] = True
        result["https_status_code"] = https_response.status_code
        result["https_final_url"] = str(https_response.url)

    except httpx.RequestError:
        pass

    # Check HTTP
    try:
        http_response = httpx.get(
            f"http://{domain}",
            follow_redirects=False,
            timeout=10.0,
        )

        result["http_available"] = True
        result["http_status_code"] = http_response.status_code
        result["http_final_url"] = str(http_response.url)

        location = http_response.headers.get("location", "")

        if location.lower().startswith("https://"):
            result["http_redirects_to_https"] = True

    except httpx.RequestError:
        pass

    return result