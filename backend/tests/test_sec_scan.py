import asyncio
import struct
import unittest
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
from fastapi.testclient import TestClient

from app.core.cache import ScanCache
from app.core.config import Settings
from app.core.dedup import InFlightDeduplicator
from app.core.history import ScanHistoryStore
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
from app.findings.content import interpret_content, interpret_js_secrets
from app.findings.dns import (
    evaluate_spoofing_matrix,
    interpret_dkim,
    interpret_dmarc,
    interpret_spf,
    interpret_spoofing_matrix,
)
from app.findings.dns_security import (
    interpret_asn_info,
    interpret_caa,
    interpret_ct_logs,
    interpret_ns_redundancy,
    interpret_subdomain_takeover,
)
from app.findings.exposure import interpret_exposure
from app.findings.headers import interpret_headers
from app.findings.https import interpret_http3, interpret_https
from app.findings.supply_chain import interpret_supply_chain
from app.findings.tls import interpret_tls
from app.scanners.content import (
    check_html_content,
    extract_same_origin_scripts,
    mask_secret,
    scan_text_for_secrets,
)
from app.scanners.dns import _count_spf_lookups, _parse_dkim_record
from app.scanners.dns_security import (
    analyze_ns_redundancy,
    match_cloud_provider,
    match_takeover_fingerprint,
    parse_caa_records,
)
from app.scanners.domain_intel import (
    check_ct_logs,
    parse_ct_log_entries,
    parse_cymru_asn_txt,
    parse_cymru_origin_txt,
    reverse_ipv4,
)
from app.scanners.exposure import (
    _is_api_spec_exposed,
    _is_change_password_present,
    _is_ds_store_exposed,
    _is_env_exposed,
    _is_git_head_exposed,
    _is_valid_security_txt,
    _is_valid_sitemap_xml,
    parse_security_txt,
)
from app.scanners.headers import (
    _parse_cookies,
    _parse_csp,
    _parse_hsts,
    detect_waf_challenge,
)
from app.scanners.http_client import (
    MAX_STREAM_BYTES,
    PinnedAsyncHTTPTransport,
    SafeHttpResponse,
    _build_pinned_request_args,
    safe_fetch,
)
from app.scanners.https import parse_alt_svc
from app.scanners.supply_chain import compute_supply_chain_trust_score
from app.scanners.tls import build_pqc_client_hello, parse_server_hello_key_share_group
from app.scoring.attack_chains import correlate_attack_chains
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
                "current_value",
                "recommended_value",
                "raw_telemetry",
            ):
                self.assertIn(required_key, finding)
                self.assertTrue(str(finding["current_value"]).strip())
                self.assertTrue(str(finding["recommended_value"]).strip())


class TestAPIEndpointsAndHardening(unittest.TestCase):
    def setUp(self):
        self.store = InMemoryTTLStore()
        self.app = create_app(settings=_dev_settings(), store=self.store)
        self.client = TestClient(self.app)

    def test_health_endpoint(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body["status"], "online")
        self.assertEqual(body["version"], "4.1.0")
        self.assertEqual(body["signing_algorithm"], "Ed25519")
        self.assertEqual(body["quota"]["limit"], 5)
        self.assertEqual(body["quota"]["remaining"], 5)
        self.assertIn("T", body["quota"]["reset_at"])
        self.assertEqual(resp.headers.get("X-RateLimit-Limit"), "5")
        self.assertEqual(resp.headers.get("X-RateLimit-Remaining"), "5")

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_cache_hit_does_not_deduct_daily_quota(self, mock_run_scan):
        mock_run_scan.side_effect = lambda d, **kw: _mock_scan_payload(d)

        # 1st scan (miss) -> consumes 1 of 5
        r1 = self.client.post("/api/scans", json={"domain": "example.com"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.headers["X-RateLimit-Limit"], "5")
        self.assertEqual(r1.headers["X-RateLimit-Remaining"], "4")
        self.assertFalse(r1.json()["meta"]["cached"])

        # 2nd scan (cache hit) -> must NOT deduct quota (still 4 remaining)
        r2 = self.client.post("/api/scans", json={"domain": "example.com"})
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(r2.headers["X-RateLimit-Remaining"], "4")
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
        self.assertEqual(burst_resp.headers["X-RateLimit-Limit"], "5")

        # Now test 5/day quota by clearing burst key between distinct uncached domains
        for i in range(3, 6):
            asyncio.run(self.store.delete("rate:burst:testclient"))
            resp = self.client.post("/api/scans", json={"domain": f"d{i}.com"})
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.headers["X-RateLimit-Remaining"], str(5 - i))

        # 6th uncached scan within 24h must fail with 429
        asyncio.run(self.store.delete("rate:burst:testclient"))
        quota_resp = self.client.post("/api/scans", json={"domain": "d6.com"})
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

    def test_js_secret_detection_masking_and_api_spec_probes(self):
        fake_stripe = "sk_" + "live_" + "51H9xYzAbCdEfGhIjKlMnOpQrabcd"
        fake_aws = "AKIA" + "1234567890ABCDEF"
        fake_google = "AIza" + "SyDummyKeyValue12345678901234567890"

        self.assertEqual(
            mask_secret(fake_stripe),
            "sk_live_****abcd",
        )

        # Public anon JWT should NOT trigger a secret alert; service_role JWT MUST trigger
        anon_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYW5vbiJ9.sig1234567890"
        svc_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoic2VydmljZV9yb2xlIn0.sig999999abcd"
        js_bundle = (
            f'const aws = "{fake_aws}";\n'
            f'const stripe = "{fake_stripe}";\n'
            f'const google = "{fake_google}";\n'
            f'const anon = "{anon_jwt}";\n'
            f'const svc = "{svc_jwt}";\n'
        )
        matches = scan_text_for_secrets(js_bundle, "https://example.com/assets/app.js")
        types = {m["type"] for m in matches}
        self.assertIn("AWS Access Key", types)
        self.assertIn("Stripe Live Key", types)
        self.assertIn("Google API Key", types)
        self.assertIn("JWT / Service Key", types)
        self.assertEqual(len(matches), 4)
        for m in matches:
            self.assertIn("****", m["masked"])
            self.assertNotIn(fake_aws, m["masked"])
            self.assertNotIn("51H9xYzAbCdEf", m["masked"])

        finding = interpret_js_secrets({
            "scripts_scanned": 1,
            "script_urls": ["https://example.com/assets/app.js"],
            "secrets_found": matches,
        })
        self.assertEqual(finding["status"], "CRITICAL")

        # Same-origin extraction respects cap of 4
        extracted = extract_same_origin_scripts(
            "https://example.com/",
            [
                "/a.js",
                "https://cdn.other.com/ext.js",
                "https://example.com/b.js",
                "/c.js",
                "/d.js",
                "/e.js",
            ],
        )
        self.assertEqual(len(extracted), 4)
        self.assertNotIn("https://cdn.other.com/ext.js", extracted)

        # API spec false-positive filter
        self.assertTrue(_is_api_spec_exposed(200, "application/json", '{"openapi":"3.1.0","paths":{}}'))
        self.assertFalse(_is_api_spec_exposed(200, "text/html", "<html>SPA</html>"))
        self.assertFalse(_is_api_spec_exposed(200, "application/json", '{"status":"ok"}'))

        exp_findings = interpret_exposure({
            "git_exposed": False,
            "env_exposed": False,
            "ds_store_exposed": False,
            "security_txt_present": True,
            "exposed_api_specs": ["/openapi.json"],
        })
        spec_finding = [f for f in exp_findings if f["id"] == "exposed_api_specs"][0]
        self.assertEqual(spec_finding["status"], "WARNING")

    def test_cymru_asn_parsing(self):
        self.assertEqual(reverse_ipv4("8.8.8.4"), "4.8.8.8")
        origin = parse_cymru_origin_txt("15169 | 8.8.8.0/24 | US | arin | 2023-12-28")
        self.assertEqual(origin["asn"], "15169")
        self.assertEqual(origin["bgp_prefix"], "8.8.8.0/24")
        self.assertEqual(origin["country_code"], "US")

        org = parse_cymru_asn_txt("15169 | US | arin | 2000-03-30 | GOOGLE, US")
        self.assertEqual(org, "GOOGLE, US")

        asn_finding = interpret_asn_info({
            "available": True,
            "ip": "8.8.8.8",
            "asn": "15169",
            "bgp_prefix": "8.8.8.0/24",
            "country_code": "US",
            "org_name": "GOOGLE, US",
        })
        self.assertEqual(asn_finding["id"], "asn_intel")
        self.assertEqual(asn_finding["status"], "INFO")

    def test_email_spoofing_risk_matrix(self):
        m_prot = evaluate_spoofing_matrix(
            {"has_mx": True, "records": ["10 mx.example.com."]},
            {"present": True, "valid": True, "policy": "hardfail"},
            {"discovered": [{"selector": "google", "public_key_present": True}]},
            {"present": True, "valid": True, "policy": "reject", "subdomain_policy": "reject"},
        )
        self.assertEqual(m_prot["direct_domain_spoofing"], "PROTECTED")
        self.assertEqual(m_prot["subdomain_spoofing"], "PROTECTED")
        self.assertEqual(m_prot["parked_domain_risk"], "PROTECTED")

        m_partial = evaluate_spoofing_matrix(
            {"has_mx": True, "records": ["10 mx.example.com."]},
            {"present": True, "valid": True, "policy": "softfail"},
            {"discovered": []},
            {"present": True, "valid": True, "policy": "quarantine", "subdomain_policy": "none"},
        )
        self.assertEqual(m_partial["direct_domain_spoofing"], "PARTIAL")
        self.assertEqual(m_partial["subdomain_spoofing"], "VULNERABLE")

        # Parked domain missing Null MX and strict SPF/DMARC -> WARNING
        m_parked = evaluate_spoofing_matrix(
            {"has_mx": False, "records": []},
            {"present": False, "valid": False, "policy": None},
            {"discovered": []},
            {"present": False, "valid": False, "policy": None},
        )
        self.assertEqual(m_parked["direct_domain_spoofing"], "VULNERABLE")
        self.assertEqual(m_parked["parked_domain_risk"], "WARNING")

        f_matrix = interpret_spoofing_matrix(
            {"has_mx": False, "records": []},
            {"present": False, "valid": False, "policy": None},
            {"discovered": []},
            {"present": False, "valid": False, "policy": None},
        )
        self.assertEqual(f_matrix["id"], "email_spoofing_matrix")
        self.assertEqual(f_matrix["status"], "WARNING")
        self.assertIn("spoofing_matrix", f_matrix["raw_telemetry"])

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_svg_badge_endpoint_cached_fresh_and_rate_limited(self, mock_run_scan):
        mock_run_scan.return_value = {**_mock_scan_payload("example.com"), "score": 92}

        # 1st badge request (uncached -> runs scan, returns A 92/100 SVG)
        r1 = self.client.get("/api/badge/example.com.svg")
        self.assertEqual(r1.status_code, 200)
        self.assertIn("image/svg+xml", r1.headers["content-type"])
        self.assertEqual(r1.headers["cache-control"], "public, max-age=3600")
        self.assertIn("SEC//SCAN", r1.text)
        self.assertIn("A 92/100", r1.text)
        root = ET.fromstring(r1.text)
        self.assertTrue(root.tag.endswith("svg"))

        # 2nd badge request (cached -> does NOT re-run scan)
        r2 = self.client.get("/api/badge/example.com.svg")
        self.assertEqual(r2.status_code, 200)
        self.assertEqual(mock_run_scan.await_count, 1)

        # Exhaust burst limit (2 requests / 60s) then request uncached badge -> UNSCANNED SVG
        self.client.get("/api/badge/other1.com.svg")
        self.client.get("/api/badge/other2.com.svg")
        r_limited = self.client.get("/api/badge/other3.com.svg")
        self.assertEqual(r_limited.status_code, 200)
        self.assertIn("image/svg+xml", r_limited.headers["content-type"])
        self.assertIn("UNSCANNED", r_limited.text)
        ET.fromstring(r_limited.text)

    def test_http3_and_security_txt_expiry_validation(self):
        alt = parse_alt_svc('h3=":443"; ma=86400, h3-29=":443"; ma=86400')
        self.assertTrue(alt["http3_supported"])
        f_h3 = interpret_http3(alt)
        self.assertEqual(f_h3["status"], "SECURE")

        soon = (datetime.now(timezone.utc) + timedelta(days=5)).isoformat()
        expired = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()

        parsed_soon = parse_security_txt(
            200,
            "text/plain",
            f"Contact: mailto:sec@example.com\nExpires: {soon}\nCanonical: https://example.com/.well-known/security.txt\n",
        )
        self.assertTrue(parsed_soon["present"])
        self.assertTrue(parsed_soon["expiring_soon"])
        exp_warn = [
            f
            for f in interpret_exposure({"security_txt_present": True, "security_txt": parsed_soon})
            if f["id"] == "security_txt"
        ][0]
        self.assertEqual(exp_warn["status"], "WARNING")

        parsed_expired = parse_security_txt(
            200, "text/plain", f"Contact: mailto:sec@example.com\nExpires: {expired}\n"
        )
        self.assertTrue(parsed_expired["expired"])

    def test_compliance_summary_and_history_drift(self):
        # Verify compliance_summary is computed in calculate_score
        scored = calculate_score({
            "https": {"finding": interpret_https({"https_available": True, "http_available": True, "http_redirects_to_https": True, "permanent_redirect": True})},
            "tls": {"finding": interpret_tls({"valid": False, "error": "expired"})},
        })
        self.assertIn("compliance_summary", scored)
        self.assertIn("owasp", scored["compliance_summary"])
        self.assertIn("pci_dss", scored["compliance_summary"])
        self.assertIn("soc2", scored["compliance_summary"])
        for f in scored["findings"]:
            self.assertIn("compliance", f)

        # Verify drift calculation & regression tracking
        store = InMemoryTTLStore()
        hist = ScanHistoryStore(store)
        snap1 = {
            "score": 85,
            "findings": [
                {"id": "hsts", "severity": "warning"},
                {"id": "csp", "severity": "warning"},
            ],
            "meta": {"scanned_at": "2026-12-10T00:00:00Z"},
        }
        snap2 = {
            "score": 70,
            "findings": [
                {"id": "csp", "severity": "warning"},
                {"id": "tls", "severity": "critical"},
            ],
            "meta": {"scanned_at": "2026-12-11T00:00:00Z"},
        }
        d1 = asyncio.run(hist.record_and_compute_drift("example.com", snap1))
        self.assertIsNone(d1["previous_score"])
        d2 = asyncio.run(hist.record_and_compute_drift("example.com", snap2))
        self.assertEqual(d2["previous_score"], 85)
        self.assertEqual(d2["score_delta"], -15)
        self.assertEqual(d2["resolved_findings"], ["hsts"])
        self.assertEqual(d2["new_regressions"], ["tls"])
        self.assertEqual(len(d2["sparkline"]), 2)

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_ci_gate_endpoint_pass_fail_and_api_key_bypass(self, mock_run_scan):
        ci_app = create_app(
            settings=_dev_settings(
                env="production",
                turnstile_secret_key="secret-123",
                ci_api_keys=["ci-secret-token"],
            ),
            store=InMemoryTTLStore(),
        )
        ci_client = TestClient(ci_app)

        mock_run_scan.return_value = {
            **_mock_scan_payload("good.com"),
            "score": 90,
            "summary": {"critical": 0, "warnings": 1, "passed": 10, "not_checked": 0},
        }

        # Pass with CI API key (even with repeated burst requests) -> 200
        for _ in range(4):
            ok = ci_client.post(
                "/api/ci/check",
                json={"domain": "good.com", "min_score": 80, "fail_on_critical": True, "refresh": True},
                headers={"X-API-Key": "ci-secret-token"},
            )
            self.assertEqual(ok.status_code, 200)
            self.assertTrue(ok.json()["passed"])
            self.assertEqual(ok.json()["grade"], "A")

        # Fail when score < min_score or critical > 0 -> 422
        mock_run_scan.return_value = {
            **_mock_scan_payload("bad.com"),
            "score": 65,
            "summary": {"critical": 1, "warnings": 2, "passed": 8, "not_checked": 0},
        }
        fail = ci_client.post(
            "/api/ci/check",
            json={"domain": "bad.com", "min_score": 80, "fail_on_critical": True},
            headers={"X-API-Key": "ci-secret-token"},
        )
        self.assertEqual(fail.status_code, 422)
        body = fail.json()
        self.assertFalse(body["passed"])
        self.assertEqual(len(body["blocking_reasons"]), 2)

    def test_pinned_transport_socket_pinning(self):
        captured = {}

        class _FakeInnerTransport(httpx.AsyncBaseTransport):
            async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
                captured["url"] = str(request.url)
                captured["host"] = request.headers.get("host")
                captured["sni"] = request.extensions.get("sni_hostname")
                return httpx.Response(200, text="ok")

        res = DomainResolution(domain="example.com", ipv4=["93.184.216.34"], ipv6=[])
        transport = PinnedAsyncHTTPTransport(
            inner=_FakeInnerTransport(),
            resolution_cache={"example.com": res},
        )
        req = httpx.Request("GET", "https://example.com/test")
        resp = asyncio.run(transport.handle_async_request(req))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(captured["url"], "https://93.184.216.34/test")
        self.assertEqual(captured["host"], "example.com")
        self.assertEqual(captured["sni"], "example.com")

    def test_pqc_tls_client_hello_and_server_hello_parsing(self):
        hello = build_pqc_client_hello("example.com")
        self.assertEqual(hello[0], 0x16)
        self.assertIn(b"example.com", hello)

        # Build a synthetic TLS 1.3 ServerHello with key_share group 0x11EC (X25519MLKEM768)
        ext_ks = struct.pack("!HHHH", 0x0033, 4, 0x11EC, 0)
        sh_body = (
            struct.pack("!H", 0x0303)
            + (b"\x01" * 32)
            + b"\x00"  # session_id len
            + struct.pack("!H", 0x1301)
            + b"\x00"  # compression
            + struct.pack("!H", len(ext_ks))
            + ext_ks
        )
        sh_hs = b"\x02" + len(sh_body).to_bytes(3, "big") + sh_body
        record = struct.pack("!BHH", 0x16, 0x0303, len(sh_hs)) + sh_hs
        self.assertEqual(parse_server_hello_key_share_group(record), 0x11EC)

    def test_attack_chain_correlation_and_supply_chain_scoring(self):
        findings = [
            {"id": "cors_audit", "severity": "critical"},
            {"id": "cookies", "severity": "warning"},
            {"id": "csp", "severity": "warning"},
            {"id": "sri", "severity": "warning"},
            {"id": "spf", "severity": "warning"},
            {"id": "dmarc", "severity": "warning"},
        ]
        chains = correlate_attack_chains(
            findings,
            {"mx": {"result": {"has_mx": True}}, "headers": {"result": {"cookies": [{"name": "sid"}]}}},
        )
        chain_ids = {c["id"] for c in chains}
        self.assertIn("session_hijack_chain", chain_ids)
        self.assertIn("xss_ato_chain", chain_ids)
        self.assertIn("domain_spoofing_chain", chain_ids)

        trust = compute_supply_chain_trust_score([
            {"missing_sri_count": 2, "types": ["script"]},
            {"missing_sri_count": 0, "types": ["iframe"]},
        ])
        self.assertEqual(trust, 100 - 24 - 8)
        sc_finding = interpret_supply_chain({
            "trust_score": trust,
            "vendor_count": 2,
            "missing_sri_total": 2,
            "vendors": [],
        })
        self.assertEqual(sc_finding["status"], "WARNING")

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_ed25519_signed_audit_proof_and_verify_endpoint(self, mock_run_scan):
        mock_run_scan.return_value = _mock_scan_payload("example.com")

        # Fetch signing public key PEM
        pem_resp = self.client.get("/.well-known/sec-scan-signing-key.pem")
        self.assertEqual(pem_resp.status_code, 200)
        self.assertIn("BEGIN PUBLIC KEY", pem_resp.text)

        # Fresh scan includes Ed25519 verification block
        scan_resp = self.client.post("/api/scans", json={"domain": "example.com"})
        self.assertEqual(scan_resp.status_code, 200)
        report = scan_resp.json()
        self.assertIn("verification", report)
        self.assertEqual(report["verification"]["algorithm"], "Ed25519")

        # Verify fresh report -> valid=True, registered=True
        v_fresh = self.client.post("/api/verify", json=report)
        self.assertEqual(v_fresh.status_code, 200)
        v_body = v_fresh.json()
        self.assertTrue(v_body["valid"])
        self.assertTrue(v_body["registered"])
        self.assertEqual(v_body["domain"], "example.com")
        self.assertEqual(v_body["score"], 85)
        self.assertEqual(v_body["grade"], "A")
        self.assertTrue(v_body["issued_at"])

        # Cached copy also verifies valid=True, registered=True despite meta.cached=True
        cached_report = self.client.post("/api/scans", json={"domain": "example.com"}).json()
        self.assertTrue(cached_report["meta"]["cached"])
        v_cached = self.client.post("/api/verify", json=cached_report).json()
        self.assertTrue(v_cached["valid"])
        self.assertTrue(v_cached["registered"])

        # Missing Redis registry entry -> valid=True but registered=False
        sha = report["verification"]["payload_sha256"]
        asyncio.run(self.store.delete(f"proof:{sha}"))
        v_unreg = self.client.post("/api/verify", json=report).json()
        self.assertTrue(v_unreg["valid"])
        self.assertFalse(v_unreg["registered"])

        # Tampering with score breaks signature -> valid=False, registered=False
        tampered = {**report, "score": 100}
        v_tampered = self.client.post("/api/verify", json=tampered).json()
        self.assertFalse(v_tampered["valid"])
        self.assertFalse(v_tampered["registered"])

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_health_quota_tracking_without_incrementing(self, mock_run_scan):
        mock_run_scan.side_effect = lambda d, **kw: _mock_scan_payload(d)
        # /health must never deduct quota across repeated calls
        self.assertEqual(self.client.get("/health").json()["quota"]["remaining"], 5)
        self.assertEqual(self.client.get("/health").json()["quota"]["remaining"], 5)
        # Run 1 uncached scan -> remaining drops to 4
        self.assertEqual(
            self.client.post("/api/scans", json={"domain": "quota-check.com"}).status_code,
            200,
        )
        h_after = self.client.get("/health").json()
        self.assertEqual(h_after["quota"]["remaining"], 4)

    @patch("main.run_scan", new_callable=AsyncMock)
    def test_cors_headers_preserved_on_429_and_403_errors(self, mock_run_scan):
        mock_run_scan.side_effect = lambda d, **kw: _mock_scan_payload(d)
        prod_app = create_app(
            settings=_dev_settings(
                env="production",
                turnstile_secret_key="secret-123",
                allowed_origins=["https://sec-scan.codewhix.lol"],
            ),
            store=InMemoryTTLStore(),
        )
        prod_client = TestClient(prod_app)

        # 403 Turnstile rejection from allowed origin MUST carry ACAO & rate headers
        r_403 = prod_client.post(
            "/api/scans",
            json={"domain": "example.com"},
            headers={"Origin": "https://sec-scan.codewhix.lol"},
        )
        self.assertEqual(r_403.status_code, 403)
        self.assertEqual(
            r_403.headers.get("access-control-allow-origin"),
            "https://sec-scan.codewhix.lol",
        )
        self.assertEqual(r_403.headers.get("x-ratelimit-limit"), "5")

        # 429 Burst limit from allowed origin MUST carry ACAO, X-RateLimit-*, and Retry-After
        with patch("main.verify_turnstile_token", new_callable=AsyncMock):
            no_turnstile_app = create_app(
                settings=_dev_settings(
                    env="production",
                    turnstile_secret_key="",
                    allowed_origins=["https://sec-scan.codewhix.lol"],
                ),
                store=InMemoryTTLStore(),
            )
            c = TestClient(no_turnstile_app)
            origin_hdr = {"Origin": "https://sec-scan.codewhix.lol"}
            self.assertEqual(
                c.post("/api/scans", json={"domain": "a.com"}, headers=origin_hdr).status_code,
                200,
            )
            self.assertEqual(
                c.post("/api/scans", json={"domain": "b.com"}, headers=origin_hdr).status_code,
                200,
            )
            r_429 = c.post("/api/scans", json={"domain": "c.com"}, headers=origin_hdr)
            self.assertEqual(r_429.status_code, 429)
            self.assertEqual(
                r_429.headers.get("access-control-allow-origin"),
                "https://sec-scan.codewhix.lol",
            )
            self.assertIn("Retry-After", r_429.headers)
            self.assertEqual(r_429.headers.get("x-ratelimit-limit"), "5")
            self.assertEqual(r_429.headers.get("x-ratelimit-remaining"), "3")

    def test_waf_bot_challenge_detection_and_header_annotation(self):
        cf_waf = detect_waf_challenge(
            403,
            httpx.Headers({"server": "cloudflare", "cf-mitigated": "challenge"}),
            "<html><title>Just a moment...</title></html>",
        )
        self.assertTrue(cf_waf["waf_challenge_detected"])
        self.assertEqual(cf_waf["waf_provider"], "Cloudflare")

        ak_waf = detect_waf_challenge(
            403,
            httpx.Headers({"server": "AkamaiGHost"}),
            "Access Denied. Reference #18.1234abcd",
        )
        self.assertTrue(ak_waf["waf_challenge_detected"])
        self.assertEqual(ak_waf["waf_provider"], "Akamai")

        aws_waf = detect_waf_challenge(
            405,
            httpx.Headers({"x-amzn-waf-action": "captcha"}),
            "",
        )
        self.assertTrue(aws_waf["waf_challenge_detected"])
        self.assertEqual(aws_waf["waf_provider"], "AWS WAF")

        findings = interpret_headers({
            "available": True,
            "status_code": 403,
            "headers": {k: {"present": False, "value": None} for k in [
                "strict-transport-security",
                "content-security-policy",
                "x-content-type-options",
                "referrer-policy",
                "permissions-policy",
                "x-frame-options",
                "cross-origin-opener-policy",
                "cross-origin-resource-policy",
                "cross-origin-embedder-policy",
            ]},
            "parsed": {"hsts": {"present": False}, "csp": {"present": False, "has_frame_ancestors": False}},
            "cookies": [],
            "disclosure": {"server": "cloudflare"},
            "cdn_waf": ["Cloudflare"],
            "cors": {},
            "waf_challenge_detected": True,
            "waf_challenge": cf_waf,
        })
        csp_f = [f for f in findings if f["id"] == "csp"][0]
        self.assertTrue(csp_f["evidence"]["waf_challenge_detected"])
        self.assertEqual(csp_f["evidence"]["waf_provider"], "Cloudflare")
        self.assertIn("Cloudflare", csp_f["summary"])
        self.assertEqual(csp_f["current_value"], "MISSING")
        self.assertIn("Content-Security-Policy", csp_f["recommended_value"])

    def test_ns_redundancy_and_caa_iodef_parsing(self):
        # Single NS -> WARNING
        single_ns = analyze_ns_redundancy(["ns1.example.com."], {"ns1.example.com": ["198.51.100.10"]})
        f_single = interpret_ns_redundancy(single_ns)
        self.assertEqual(f_single["status"], "WARNING")

        # Same /24 subnet -> WARNING
        same_sub = analyze_ns_redundancy(
            ["ns1.example.com", "ns2.example.com"],
            {"ns1.example.com": ["198.51.100.10"], "ns2.example.com": ["198.51.100.20"]},
        )
        f_same = interpret_ns_redundancy(same_sub)
        self.assertEqual(f_same["status"], "WARNING")

        # Diverse /24 subnets -> SECURE
        diverse_ns = analyze_ns_redundancy(
            ["ns1.example.com", "ns2.example.com"],
            {"ns1.example.com": ["198.51.100.10"], "ns2.example.com": ["203.0.113.20"]},
        )
        f_ok = interpret_ns_redundancy(diverse_ns)
        self.assertEqual(f_ok["status"], "SECURE")

        # CAA parser for issue, issuewild, and iodef
        caa_parsed = parse_caa_records([
            '0 issue "letsencrypt.org"',
            '0 issuewild "digicert.com"',
            '0 iodef "mailto:security@example.com"',
        ])
        self.assertEqual(caa_parsed["issue"], ["letsencrypt.org"])
        self.assertEqual(caa_parsed["issuewild"], ["digicert.com"])
        self.assertEqual(caa_parsed["iodef"], ["mailto:security@example.com"])
        f_caa = interpret_caa({"present": True, "records": ['0 iodef "mailto:security@example.com"'], **caa_parsed})
        self.assertEqual(f_caa["status"], "SECURE")
        self.assertIn("mailto:security@example.com", f_caa["summary"])


if __name__ == "__main__":
    unittest.main()
