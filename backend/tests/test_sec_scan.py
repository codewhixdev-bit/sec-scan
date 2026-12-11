import asyncio
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from app.core.cache import ScanCache
from app.core.config import Settings
from app.core.dedup import InFlightDeduplicator
from app.core.rate_limit import DualWindowRateLimiter
from app.core.security import (
    DomainResolution,
    SSRFBlockedError,
    check_blocked_domain,
    get_client_ip,
    is_public_ip,
    resolve_and_validate_host_sync,
    validate_domain_syntax,
)
from app.core.store import InMemoryTTLStore
from app.findings.content import interpret_content
from app.findings.dns import interpret_dkim, interpret_dmarc, interpret_spf
from app.findings.dns_security import (
    interpret_ct_logs,
    interpret_subdomain_takeover,
)
from app.findings.exposure import interpret_exposure
from app.findings.headers import interpret_headers
from app.findings.https import interpret_https
from app.findings.tls import interpret_tls
from app.scanners.content import check_html_content
from app.scanners.dns import _count_spf_lookups, _parse_dkim_record
from app.scanners.dns_security import match_cloud_provider, match_takeover_fingerprint
from app.scanners.domain_intel import check_ct_logs, parse_ct_log_entries
from app.scanners.exposure import (
    _is_change_password_present,
    _is_ds_store_exposed,
    _is_env_exposed,
    _is_git_head_exposed,
    _is_valid_security_txt,
    _is_valid_sitemap_xml,
)
from app.scanners.headers import _parse_cookies, _parse_csp, _parse_hsts
from app.scanners.http_client import (
    MAX_STREAM_BYTES,
    SafeHttpResponse,
    _build_pinned_request_args,
    safe_fetch,
)
from app.scoring.score import calculate_score
from main import create_app


def _dev_settings(**overrides) -> Settings:
    defaults = {
        "env": "dev",
        "upstash_redis_rest_url": "",
        "upstash_redis_rest_token": "",
        "turnstile_secret_key": "",
        "allowed_origins": ["https://sec-scan.codewhix.lol"],
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _mock_scan_payload(domain: str = "example.com") -> dict:
    return {
        "domain": domain,
        "status": "completed",
        "score": 85,
        "summary": {"critical": 0, "warnings": 2, "passed": 10, "not_checked": 0},
        "categories": {},
        "findings": [],
        "checks": {},
        "meta": {"cached": False, "duration_ms": 120},
    }


class TestSecurityAndSSRF(unittest.TestCase):
    def test_validate_domain_syntax(self):
        self.assertEqual(validate_domain_syntax("  Example.COM. "), "example.com")
        for bad in ["", "https://example.com", "example.com/path", "127.0.0.1"]:
            with self.assertRaises(ValueError):
                validate_domain_syntax(bad)

    def test_blocked_domain_suffixes(self):
        for blocked in [
            "whitehouse.gov",
            "army.mil",
            "hidden.onion",
            "printer.local",
            "db.internal",
            "codewhix.lol",
            "sec-scan.codewhix.lol",
            "sec-scan-api.onrender.com",
            "localhost",
        ]:
            with self.assertRaises(SSRFBlockedError):
                check_blocked_domain(blocked)

        # Allowed public domain
        check_blocked_domain("example.com")

    def test_is_public_ip(self):
        self.assertTrue(is_public_ip("8.8.8.8"))
        self.assertTrue(is_public_ip("2606:4700:4700::1111"))
        for private_ip in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
            "169.254.169.254",
            "::1",
            "::ffff:127.0.0.1",
        ]:
            self.assertFalse(is_public_ip(private_ip))

    @patch("app.core.security.socket.getaddrinfo")
    def test_resolve_blocks_private_ip(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, "", ("169.254.169.254", 0))]
        with self.assertRaises(SSRFBlockedError):
            resolve_and_validate_host_sync("evil-metadata.example.com")

    @patch("app.core.security.socket.getaddrinfo")
    def test_resolve_allows_public_ip(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [(2, 1, 6, "", ("93.184.216.34", 0))]
        res = resolve_and_validate_host_sync("example.com")
        self.assertEqual(res.ipv4, ["93.184.216.34"])

    def test_get_client_ip_trusted_proxy_handling(self):
        req_cf = SimpleNamespace(
            headers={"cf-connecting-ip": "151.101.1.69", "x-forwarded-for": "1.2.3.4"},
            client=SimpleNamespace(host="10.0.0.1"),
        )
        self.assertEqual(get_client_ip(req_cf), "151.101.1.69")

        # Spoofed left XFF entry is ignored; rightmost public IP is selected
        req_xff = SimpleNamespace(
            headers={"x-forwarded-for": "8.8.4.4, 93.184.216.34, 10.20.30.40"},
            client=SimpleNamespace(host="10.0.0.1"),
        )
        self.assertEqual(get_client_ip(req_xff), "93.184.216.34")

    def test_dns_rebinding_ip_pinning(self):
        res_v4 = DomainResolution(domain="example.com", ipv4=["93.184.216.34"], ipv6=[])
        pinned_url, headers, extensions = _build_pinned_request_args(
            "https://example.com/security.txt", res_v4
        )
        self.assertEqual(pinned_url, "https://93.184.216.34/security.txt")
        self.assertEqual(headers["Host"], "example.com")
        self.assertEqual(extensions["sni_hostname"], "example.com")

        res_v6 = DomainResolution(
            domain="example.com", ipv4=[], ipv6=["2606:4700:4700::1111"]
        )
        pinned_v6, _, _ = _build_pinned_request_args("https://example.com/", res_v6)
        self.assertEqual(pinned_v6, "https://[2606:4700:4700::1111]/")


class TestStreamingAndDeduplication(unittest.IsolatedAsyncioTestCase):
    async def test_streaming_cutoff_at_1_5_mb(self):
        class _FakeStreamResponse:
            status_code = 200
            is_redirect = False
            encoding = "utf-8"
            headers = httpx.Headers({"content-type": "text/html"})

            async def __aenter__(self):
                return self

            async def __aexit__(self, *args):
                return False

            async def aiter_bytes(self):
                # Emit 4 chunks of 512 KB each (2 MB total) -> must stop at 1.5 MB
                chunk = b"a" * (512 * 1024)
                for _ in range(4):
                    yield chunk

        fake_client = MagicMock(spec=httpx.AsyncClient)
        fake_client.stream.return_value = _FakeStreamResponse()

        resolution = DomainResolution(domain="example.com", ipv4=["93.184.216.34"], ipv6=[])
        resp = await safe_fetch(
            "https://example.com/",
            fake_client,
            initial_resolution=resolution,
        )

        self.assertTrue(resp.truncated)
        self.assertEqual(len(resp.body_text.encode("utf-8")), MAX_STREAM_BYTES)

    async def test_in_flight_deduplication_runs_once(self):
        store = InMemoryTTLStore()
        dedup = InFlightDeduplicator(store)
        calls = 0

        async def _slow_scan():
            nonlocal calls
            calls += 1
            await asyncio.sleep(0.05)
            return {"domain": "example.com", "score": 99}

        results = await asyncio.gather(
            *[dedup.run("example.com", _slow_scan) for _ in range(5)]
        )
        self.assertEqual(calls, 1)
        self.assertTrue(all(r["score"] == 99 for r in results))


class TestScannersAndFindings(unittest.TestCase):
    def test_hsts_and_csp_parsing(self):
        hsts = _parse_hsts("max-age=31536000; includeSubDomains; preload")
        self.assertEqual(hsts["max_age"], 31536000)
        self.assertTrue(hsts["include_subdomains"])
        self.assertTrue(hsts["preload"])

        csp = _parse_csp(
            "default-src 'self'; script-src 'self' 'unsafe-inline' *; frame-ancestors 'none'"
        )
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
        lookups = _count_spf_lookups(
            "v=spf1 include:_spf.google.com include:sendgrid.net a mx ~all"
        )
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
        self.assertTrue(
            _is_env_exposed(200, "text/plain", "DB_HOST=localhost\nSECRET_KEY=xyz\n")
        )
        self.assertTrue(
            _is_valid_security_txt(200, "text/plain", "Contact: mailto:sec@example.com\n")
        )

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
                "</head></html>"
            ),
        )
        content = check_html_content("example.com", resp)
        self.assertEqual(content["mixed_content_count"], 1)
        self.assertEqual(len(content["scripts_missing_sri"]), 1)

        findings = interpret_content(content)
        self.assertEqual(findings[0]["severity"], "warning")
        self.assertEqual(findings[1]["severity"], "warning")

    def test_cors_policy_audit_variants(self):
        base = {
            "available": True,
            "headers": {
                h: {"present": False, "value": None}
                for h in [
                    "strict-transport-security",
                    "content-security-policy",
                    "x-content-type-options",
                    "x-frame-options",
                    "referrer-policy",
                    "permissions-policy",
                    "cross-origin-opener-policy",
                    "cross-origin-resource-policy",
                    "cross-origin-embedder-policy",
                ]
            },
            "parsed": {"hsts": {"present": False}, "csp": {"present": False, "has_frame_ancestors": False}},
            "cookies": [],
            "disclosure": {},
            "cdn_waf": [],
        }

        # Reflection + credentials -> CRITICAL
        f_crit = [
            f
            for f in interpret_headers({
                **base,
                "cors": {
                    "origin_sent": "https://untrusted-origin.example",
                    "access_control_allow_origin": "https://untrusted-origin.example",
                    "access_control_allow_credentials": "true",
                    "has_sensitive_context": False,
                    "raw_headers": {"access-control-allow-origin": "https://untrusted-origin.example"},
                },
            })
            if f["id"] == "cors_audit"
        ][0]
        self.assertEqual(f_crit["status"], "CRITICAL")

        # Wildcard + stateful context -> WARNING
        f_warn = [
            f
            for f in interpret_headers({
                **base,
                "cors": {
                    "origin_sent": "https://untrusted-origin.example",
                    "access_control_allow_origin": "*",
                    "access_control_allow_credentials": None,
                    "has_sensitive_context": True,
                    "raw_headers": {"access-control-allow-origin": "*"},
                },
            })
            if f["id"] == "cors_audit"
        ][0]
        self.assertEqual(f_warn["status"], "WARNING")

    def test_dkim_parsing_and_findings(self):
        # 2048-bit RSA DER SPKI length (~294 bytes)
        rsa_2048_b64 = "A" * 392
        parsed = _parse_dkim_record("google", f"v=DKIM1; k=rsa; p={rsa_2048_b64}")
        self.assertIsNotNone(parsed)
        self.assertTrue(parsed["public_key_present"])
        self.assertEqual(parsed["key_bits"], 2048)

        f_ok = interpret_dkim({"selectors_checked": ["google"], "discovered": [parsed]}, mx_result={"has_mx": True})
        self.assertEqual(f_ok["status"], "SECURE")

        # MX present with zero active DKIM -> WARNING
        f_missing = interpret_dkim({"selectors_checked": ["google", "default"], "discovered": []}, mx_result={"has_mx": True})
        self.assertEqual(f_missing["status"], "WARNING")

    def test_subdomain_takeover_fingerprints(self):
        self.assertEqual(match_cloud_provider("user.github.io"), "GitHub Pages")
        self.assertEqual(match_cloud_provider("bucket.s3.amazonaws.com"), "AWS S3")

        hit = match_takeover_fingerprint(
            "old-site.github.io",
            404,
            "<html><body>There isn't a GitHub Pages site here.</body></html>",
        )
        self.assertIsNotNone(hit)
        self.assertEqual(hit["provider"], "GitHub Pages")

        finding = interpret_subdomain_takeover({
            "hosts_checked": ["www.example.com"],
            "cnames": {"www.example.com": "old-site.github.io"},
            "cloud_targets": [{"host": "www.example.com", "cname": "old-site.github.io", "provider": "GitHub Pages"}],
            "vulnerable": [{"host": "www.example.com", "cname": "old-site.github.io", "provider": "GitHub Pages", **hit}],
        })
        self.assertEqual(finding["status"], "CRITICAL")
        self.assertIn("remediation", finding)

    def test_ct_logs_parser_and_graceful_timeout(self):
        entries = [
            {"name_value": f"sub{i}.example.com\n*.example.com", "issuer_name": "C=US, O=Let's Encrypt, CN=R3"}
            for i in range(20)
        ]
        parsed = parse_ct_log_entries(entries, "example.com")
        self.assertEqual(len(parsed["subdomains"]), 15)
        self.assertEqual(parsed["wildcards"], ["*.example.com"])
        self.assertEqual(parsed["issuers"], ["Let's Encrypt"])

        # Graceful fallback on crt.sh timeout
        fake_client = MagicMock(spec=httpx.AsyncClient)
        fake_client.get = AsyncMock(side_effect=httpx.ReadTimeout("timed out"))
        ct_res = asyncio.run(check_ct_logs("example.com", client=fake_client))
        self.assertFalse(ct_res["available"])
        finding = interpret_ct_logs(ct_res)
        self.assertEqual(finding["status"], "INFO")
        self.assertIn("raw_telemetry", finding)

    def test_expanded_exposure_and_tech_stack_fingerprinting(self):
        self.assertTrue(_is_ds_store_exposed(200, "application/octet-stream", "\x00\x00\x00\x01Bud1rest"))
        self.assertFalse(_is_ds_store_exposed(200, "text/html", "<html>SPA</html>"))
        self.assertTrue(_is_valid_sitemap_xml(200, "application/xml", '<?xml version="1.0"?><urlset></urlset>'))
        self.assertFalse(_is_valid_sitemap_xml(200, "text/html", "<html>SPA</html>"))
        self.assertTrue(_is_change_password_present(302, "text/html", "", [{"to": "https://example.com/settings/password"}]))

        exp_findings = interpret_exposure({
            "git_exposed": False,
            "env_exposed": False,
            "ds_store_exposed": True,
            "security_txt_present": True,
            "change_password_present": True,
            "sitemap_present": True,
            "robots_present": True,
            "robots_sensitive_paths": ["/admin"],
        })
        self.assertEqual(exp_findings[0]["status"], "CRITICAL")
        self.assertEqual(exp_findings[2]["id"], "well_known_discovery")

        resp = SafeHttpResponse(
            url="https://example.com/",
            status_code=200,
            headers=httpx.Headers({"content-type": "text/html"}),
            content_type="text/html",
            body_text=(
                '<html><head><meta name="generator" content="WordPress 6.5">'
                '<script src="https://example.com/wp-content/js/jquery-3.4.1.min.js"></script>'
                '<script src="https://example.com/assets/bootstrap-4.1.3.min.js"></script>'
                "</head></html>"
            ),
        )
        content = check_html_content("example.com", resp)
        self.assertIn("WordPress", content["frameworks"])
        self.assertEqual(len(content["outdated_libraries"]), 2)
        c_findings = interpret_content(content)
        tech_finding = [f for f in c_findings if f["id"] == "tech_stack"][0]
        self.assertEqual(tech_finding["status"], "WARNING")
        self.assertIn("raw_telemetry", tech_finding)


class TestScoring(unittest.TestCase):
    def test_perfect_score_reaches_100(self):
        checks = {
            "https": {
                "finding": interpret_https({
                    "https_available": True,
                    "http_available": True,
                    "http_redirects_to_https": True,
                    "permanent_redirect": True,
                })
            },
            "tls": {
                "finding": interpret_tls({
                    "valid": True,
                    "tls_version": "TLSv1.3",
                    "days_remaining": 60,
                    "legacy_tls_supported": [],
                })
            },
            "headers": {
                "findings": interpret_headers({
                    "available": True,
                    "headers": {
                        "strict-transport-security": {
                            "present": True,
                            "value": "max-age=31536000; includeSubDomains",
                        },
                        "content-security-policy": {
                            "present": True,
                            "value": "default-src 'self'; frame-ancestors 'none'",
                        },
                        "x-content-type-options": {"present": True, "value": "nosniff"},
                        "x-frame-options": {"present": True, "value": "DENY"},
                        "referrer-policy": {
                            "present": True,
                            "value": "strict-origin-when-cross-origin",
                        },
                        "permissions-policy": {"present": True, "value": "camera=()"},
                        "cross-origin-opener-policy": {
                            "present": True,
                            "value": "same-origin",
                        },
                        "cross-origin-resource-policy": {
                            "present": True,
                            "value": "same-origin",
                        },
                        "cross-origin-embedder-policy": {"present": False, "value": None},
                    },
                    "parsed": {
                        "hsts": {
                            "present": True,
                            "max_age": 31536000,
                            "include_subdomains": True,
                            "preload": False,
                        },
                        "csp": {
                            "present": True,
                            "unsafe_inline": False,
                            "unsafe_eval": False,
                            "wildcard_source": False,
                            "has_frame_ancestors": True,
                            "directives": ["default-src"],
                        },
                    },
                    "cookies": [],
                    "disclosure": {},
                    "cdn_waf": [],
                })
            },
            "content": {
                "findings": interpret_content({
                    "analyzed": True,
                    "mixed_content_count": 0,
                    "scripts_missing_sri": [],
                    "styles_missing_sri": [],
                })
            },
            "exposure": {
                "findings": interpret_exposure({
                    "git_exposed": False,
                    "env_exposed": False,
                    "security_txt_present": True,
                })
            },
            "spf": {
                "finding": interpret_spf({
                    "present": True,
                    "valid": True,
                    "multiple": False,
                    "policy": "hardfail",
                    "lookup_count": 2,
                })
            },
            "dmarc": {
                "finding": interpret_dmarc({
                    "present": True,
                    "valid": True,
                    "policy": "reject",
                    "pct": 100,
                })
            },
        }
        result = calculate_score(checks)
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["summary"]["critical"], 0)
        self.assertEqual(result["summary"]["warnings"], 0)
        for finding in result["findings"]:
            for required_key in (
                "id",
                "category",
                "title",
                "status",
                "summary",
                "remediation",
                "raw_telemetry",
            ):
                self.assertIn(required_key, finding)


class TestAPIEndpointsAndHardening(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryTTLStore()
        self.app = create_app(settings=_dev_settings(), store=self.store)
        self.client = TestClient(self.app)

    def test_health_endpoint(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()["status"], "online")

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_cache_hit_does_not_deduct_daily_quota(self, mock_run_scan):
        mock_run_scan.side_effect = lambda d, **kw: _mock_scan_payload(d)

        # 1st scan (miss) -> consumes 1 of 8
        r1 = self.client.post("/api/scans", json={"domain": "example.com"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.headers["X-RateLimit-Limit"], "8")
        self.assertEqual(r1.headers["X-RateLimit-Remaining"], "7")
        self.assertFalse(r1.json()["meta"]["cached"])

        # 2nd scan (cache hit) -> must NOT deduct quota (still 7 remaining)
        r2 = self.client.post("/api/scans", json={"domain": "example.com"})
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.headers["X-RateLimit-Remaining"], "7")
        self.assertTrue(r2.json()["meta"]["cached"])
        self.assertEqual(mock_run_scan.await_count, 1)

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_burst_and_daily_quota_rate_limits(self, mock_run_scan):
        mock_run_scan.side_effect = lambda d, **kw: _mock_scan_payload(d)

        # Burst limit: 2 requests / 60s
        self.assertEqual(
            self.client.post("/api/scans", json={"domain": "d1.com"}).status_code, 200
        )
        self.assertEqual(
            self.client.post("/api/scans", json={"domain": "d2.com"}).status_code, 200
        )
        burst_resp = self.client.post("/api/scans", json={"domain": "d3.com"})
        self.assertEqual(burst_resp.status_code, 429)
        self.assertIn("Retry-After", burst_resp.headers)
        self.assertEqual(burst_resp.headers["X-RateLimit-Limit"], "8")

        # Now test 8/day quota by clearing burst key between distinct uncached domains
        for i in range(3, 9):
            asyncio.run(self.store.delete("rate:burst:testclient"))
            resp = self.client.post("/api/scans", json={"domain": f"d{i}.com"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.headers["X-RateLimit-Remaining"], str(8 - i))

        # 9th uncached scan within 24h must fail with 429
        asyncio.run(self.store.delete("rate:burst:testclient"))
        quota_resp = self.client.post("/api/scans", json={"domain": "d9.com"})
        self.assertEqual(quota_resp.status_code, 429)
        self.assertEqual(quota_resp.headers["X-RateLimit-Remaining"], "0")
        self.assertIn("Retry-After", quota_resp.headers)

    @patch("app.core.turnstile.httpx.AsyncClient")
    @patch("main.run_scan", new_callable=AsyncMock)
    def test_turnstile_verification_enforced(self, mock_run_scan, mock_http_cls):
        mock_run_scan.return_value = _mock_scan_payload("example.com")

        prod_app = create_app(
            settings=_dev_settings(
                env="production",
                turnstile_secret_key="secret-123",
            ),
            store=InMemoryTTLStore(),
        )
        prod_client = TestClient(prod_app)

        # Missing token -> 403
        missing = prod_client.post("/api/scans", json={"domain": "example.com"})
        self.assertEqual(missing.status_code, 403)

        missing_sse = prod_client.get("/api/scans/stream?domain=example.com")
        self.assertEqual(missing_sse.status_code, 403)

        # Failed siteverify -> 403
        mock_client = AsyncMock()
        mock_client.post.return_value = SimpleNamespace(
            status_code=200,
            json=lambda: {"success": False, "error-codes": ["invalid-input-response"]},
        )
        mock_http_cls.return_value.__aenter__.return_value = mock_client

        bad_token = prod_client.post(
            "/api/scans",
            json={"domain": "example.com", "turnstile_token": "bad-tok"},
        )
        self.assertEqual(bad_token.status_code, 403)

        # Successful siteverify -> 200
        mock_client.post.return_value = SimpleNamespace(
            status_code=200,
            json=lambda: {"success": True},
        )
        ok_resp = prod_client.post(
            "/api/scans",
            json={"domain": "example.com", "turnstile_token": "good-tok"},
        )
        self.assertEqual(ok_resp.status_code, 200)

    def test_production_lockdown_openapi_and_cors(self):
        prod_app = create_app(
            settings=_dev_settings(
                env="production",
                turnstile_secret_key="secret-123",
                allowed_origins=["https://sec-scan.codewhix.lol"],
            ),
            store=InMemoryTTLStore(),
        )
        prod_client = TestClient(prod_app)

        # Docs / OpenAPI disabled in production
        self.assertEqual(prod_client.get("/docs").status_code, 404)
        self.assertEqual(prod_client.get("/redoc").status_code, 404)
        self.assertEqual(prod_client.get("/openapi.json").status_code, 404)

        # Allowed origin passes preflight & exposes rate-limit headers
        ok_cors = prod_client.options(
            "/api/scans",
            headers={
                "Origin": "https://sec-scan.codewhix.lol",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        self.assertEqual(ok_cors.status_code, 200)
        self.assertEqual(
            ok_cors.headers.get("access-control-allow-origin"),
            "https://sec-scan.codewhix.lol",
        )

        # Unallowed origin rejected in production
        bad_cors = prod_client.options(
            "/api/scans",
            headers={
                "Origin": "https://evil.example.com",
                "Access-Control-Request-Method": "POST",
            },
        )
        self.assertEqual(bad_cors.status_code, 400)

    def test_blocked_suffixes_return_400(self):
        for target in ["agency.gov", "base.mil", "site.onion", "sec-scan.codewhix.lol", "api.onrender.com"]:
            resp = self.client.post("/api/scans", json={"domain": target})
            self.assertEqual(resp.status_code, 400, f"{target} should return 400")

    def test_invalid_domain_returns_422(self):
        resp = self.client.post("/api/scans", json={"domain": "https://example.com"})
        self.assertEqual(resp.status_code, 422)


if __name__ == "__main__":
    unittest.main()
