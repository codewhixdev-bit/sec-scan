import unittest
from unittest.mock import AsyncMock, patch

import httpx
from fastapi.testclient import TestClient

from app.core.cache import ScanCache
from app.core.rate_limit import RateLimiter
from app.core.security import (
    DomainResolution,
    SSRFBlockedError,
    is_public_ip,
    resolve_and_validate_host_sync,
    validate_domain_syntax,
)
from app.findings.content import interpret_content
from app.findings.dns import interpret_dmarc, interpret_spf
from app.findings.exposure import interpret_exposure
from app.findings.headers import interpret_headers
from app.findings.https import interpret_https
from app.findings.tls import interpret_tls
from app.scanners.content import check_html_content
from app.scanners.dns import _count_spf_lookups
from app.scanners.exposure import _is_env_exposed, _is_git_head_exposed, _is_valid_security_txt
from app.scanners.headers import _parse_cookies, _parse_csp, _parse_hsts
from app.scanners.http_client import SafeHttpResponse
from app.scoring.score import calculate_score
from main import app, rate_limiter, scan_cache


class TestSecurityAndSSRF(unittest.TestCase):
    def test_validate_domain_syntax(self):
        self.assertEqual(validate_domain_syntax("  Example.COM. "), "example.com")
        for bad in ["", "https://example.com", "example.com/path", "localhost", "app.local", "127.0.0.1"]:
            with self.assertRaises(ValueError):
                validate_domain_syntax(bad)

    def test_is_public_ip(self):
        self.assertTrue(is_public_ip("8.8.8.8"))
        self.assertTrue(is_public_ip("2606:4700:4700::1111"))
        for private_ip in ["127.0.0.1", "10.0.0.1", "172.16.0.5", "192.168.1.1", "169.254.169.254", "::1", "::ffff:127.0.0.1"]:
            self.assertFalse(is_public_ip(private_ip), f"{private_ip} should be blocked")

    @patch("app.core.security.socket.getaddrinfo")
    def test_resolve_blocks_private_ip(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (2, 1, 6, "", ("169.254.169.254", 0)),
        ]
        with self.assertRaises(SSRFBlockedError):
            resolve_and_validate_host_sync("evil-metadata.example.com")

    @patch("app.core.security.socket.getaddrinfo")
    def test_resolve_allows_public_ip(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 0)),
        ]
        res = resolve_and_validate_host_sync("example.com")
        self.assertEqual(res.ipv4, ["93.184.216.34"])


class TestCacheAndRateLimit(unittest.TestCase):
    def test_cache_set_get_and_clear(self):
        cache = ScanCache(ttl_seconds=60, max_entries=2)
        cache.set("a.com", {"score": 90})
        cache.set("b.com", {"score": 80})
        cache.set("c.com", {"score": 70})
        self.assertIsNone(cache.get("a.com"))
        self.assertEqual(cache.get("b.com")["score"], 80)

    def test_rate_limiter(self):
        rl = RateLimiter(max_requests=2, window_seconds=60)
        self.assertEqual(rl.check("1.2.3.4")[0], True)
        self.assertEqual(rl.check("1.2.3.4")[0], True)
        allowed, retry = rl.check("1.2.3.4")
        self.assertFalse(allowed)
        self.assertGreaterEqual(retry, 1)


class TestScannersAndFindings(unittest.TestCase):
    def test_hsts_and_csp_parsing(self):
        hsts = _parse_hsts("max-age=31536000; includeSubDomains; preload")
        self.assertEqual(hsts["max_age"], 31536000)
        self.assertTrue(hsts["include_subdomains"])
        self.assertTrue(hsts["preload"])

        csp = _parse_csp("default-src 'self'; script-src 'self' 'unsafe-inline' *; frame-ancestors 'none'")
        self.assertTrue(csp["unsafe_inline"])
        self.assertTrue(csp["wildcard_source"])
        self.assertTrue(csp["has_frame_ancestors"])

    def test_cookie_parsing(self):
        cookies = _parse_cookies([
            "sid=abc123; Path=/; Secure; HttpOnly; SameSite=Strict",
            "prefs=dark; Path=/",
        ])
        self.assertEqual(len(cookies), 2)
        self.assertTrue(cookies[0]["secure"])
        self.assertTrue(cookies[0]["httponly"])
        self.assertEqual(cookies[0]["samesite"], "strict")
        self.assertFalse(cookies[1]["secure"])

    def test_spf_lookup_counting_and_neutral_warning(self):
        lookups = _count_spf_lookups("v=spf1 include:_spf.google.com include:sendgrid.net a mx ~all")
        self.assertEqual(lookups, 4)

        finding = interpret_spf({
            "present": True,
            "valid": True,
            "multiple": False,
            "policy": "neutral",
            "lookup_count": 1,
            "records": ["v=spf1 ?all"],
        })
        self.assertEqual(finding["severity"], "warning")
        self.assertIn("?all", finding["title"])

    def test_exposure_spa_false_positive_resistance(self):
        html = "<!doctype html><html><body>SPA fallback</body></html>"
        self.assertFalse(_is_git_head_exposed(200, "text/html", html))
        self.assertFalse(_is_env_exposed(200, "text/html", html))
        self.assertFalse(_is_valid_security_txt(200, "text/html", html))

        self.assertTrue(_is_git_head_exposed(200, "text/plain", "ref: refs/heads/main\n"))
        self.assertTrue(_is_env_exposed(200, "text/plain", "DB_HOST=localhost\nSECRET_KEY=xyz\n"))
        self.assertTrue(_is_valid_security_txt(200, "text/plain", "Contact: mailto:sec@example.com\n"))

    def test_html_mixed_content_and_sri(self):
        resp = SafeHttpResponse(
            url="https://example.com/",
            status_code=200,
            headers=httpx.Headers({"content-type": "text/html"}),
            content_type="text/html",
            body_text=(
                '<html><head>'
                '<script src="https://cdn.other.com/app.js"></script>'
                '<img src="http://example.com/logo.png">'
                '</head></html>'
            ),
        )
        content = check_html_content("example.com", resp)
        self.assertEqual(content["mixed_content_count"], 1)
        self.assertEqual(len(content["scripts_missing_sri"]), 1)

        findings = interpret_content(content)
        self.assertEqual(findings[0]["severity"], "warning")
        self.assertEqual(findings[1]["severity"], "warning")


class TestScoring(unittest.TestCase):
    def test_perfect_score_reaches_100(self):
        checks = {
            "https": {"finding": interpret_https({"https_available": True, "http_available": True, "http_redirects_to_https": True, "permanent_redirect": True})},
            "tls": {"finding": interpret_tls({"valid": True, "tls_version": "TLSv1.3", "days_remaining": 60, "legacy_tls_supported": []})},
            "headers": {"findings": interpret_headers({
                "available": True,
                "headers": {
                    "strict-transport-security": {"present": True, "value": "max-age=31536000; includeSubDomains"},
                    "content-security-policy": {"present": True, "value": "default-src 'self'; frame-ancestors 'none'"},
                    "x-content-type-options": {"present": True, "value": "nosniff"},
                    "x-frame-options": {"present": True, "value": "DENY"},
                    "referrer-policy": {"present": True, "value": "strict-origin-when-cross-origin"},
                    "permissions-policy": {"present": True, "value": "camera=()"},
                    "cross-origin-opener-policy": {"present": True, "value": "same-origin"},
                    "cross-origin-resource-policy": {"present": True, "value": "same-origin"},
                    "cross-origin-embedder-policy": {"present": False, "value": None},
                },
                "parsed": {
                    "hsts": {"present": True, "max_age": 31536000, "include_subdomains": True, "preload": False},
                    "csp": {"present": True, "unsafe_inline": False, "unsafe_eval": False, "wildcard_source": False, "has_frame_ancestors": True, "directives": ["default-src"]},
                },
                "cookies": [],
                "disclosure": {},
                "cdn_waf": [],
            })},
            "content": {"findings": interpret_content({"analyzed": True, "mixed_content_count": 0, "scripts_missing_sri": [], "styles_missing_sri": []})},
            "exposure": {"findings": interpret_exposure({"git_exposed": False, "env_exposed": False, "security_txt_present": True})},
            "spf": {"finding": interpret_spf({"present": True, "valid": True, "multiple": False, "policy": "hardfail", "lookup_count": 2})},
            "dmarc": {"finding": interpret_dmarc({"present": True, "valid": True, "policy": "reject", "pct": 100})},
        }
        result = calculate_score(checks)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["summary"]["critical"], 0)
        self.assertEqual(result["summary"]["warnings"], 0)
        self.assertIn("transport", result["categories"])


class TestAPIEndpoints(unittest.TestCase):
    def setUp(self):
        scan_cache.clear()
        rate_limiter.reset()
        self.client = TestClient(app)

    def test_health_endpoint(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "online")

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_post_scan_and_cache_hit(self, mock_run_scan):
        mock_run_scan.return_value = {
            "domain": "example.com",
            "status": "completed",
            "score": 85,
            "summary": {"critical": 0, "warnings": 2, "passed": 10, "not_checked": 0},
            "categories": {},
            "findings": [],
            "checks": {},
            "meta": {"cached": False, "duration_ms": 120},
        }

        first = self.client.post("/api/scans", json={"domain": "example.com"})
        self.assertEqual(first.status_code, 200)
        self.assertFalse(first.json()["meta"]["cached"])

        second = self.client.post("/api/scans", json={"domain": "example.com"})
        self.assertEqual(second.status_code, 200)
        self.assertTrue(second.json()["meta"]["cached"])
        self.assertEqual(mock_run_scan.await_count, 1)

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_ssrf_blocked_returns_400(self, mock_run_scan):
        mock_run_scan.side_effect = SSRFBlockedError("Blocked private IP")
        resp = self.client.post("/api/scans", json={"domain": "internal.example.com"})
        self.assertEqual(resp.status_code, 400)

    def test_invalid_domain_returns_422(self):
        resp = self.client.post("/api/scans", json={"domain": "https://example.com"})
        self.assertEqual(resp.status_code, 422)

    def test_cors_allows_vercel_preview_and_localhost(self):
        for origin in [
            "https://sec-scan.codewhix.lol",
            "https://sec-scan-iota.vercel.app",
            "https://sec-scan-git-main-codewhix.vercel.app",
            "http://localhost:5174",
        ]:
            resp = self.client.options(
                "/api/scans",
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "content-type",
                },
            )
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.headers.get("access-control-allow-origin"), origin)


if __name__ == "__main__":
    unittest.main()
