"""Unit tests for src/recon/js_scraper.py.

Focuses on the deterministic helpers — the S3 URL regex, the HTML parser
for <script src> / link refs, URL normalization, and the bucket extractor
— since the live HTTP/DNS path is exercised in integration.
"""
from __future__ import annotations

import re

from src.recon.js_scraper import (
    S3_URL_RE,
    _ScriptSrcParser,
    _looks_like_target_resource,
    _normalize_resource_url,
    extract_bucket_candidates_from_s3_urls,
)


class TestS3UrlRegex:
    def test_path_style_url(self) -> None:
        # Regex captures bucket name only (first path segment).
        matches = S3_URL_RE.findall("see https://s3.amazonaws.com/my-bucket/foo.txt")
        assert matches == ["https://s3.amazonaws.com/my-bucket"]

    def test_virtual_hosted_url(self) -> None:
        matches = S3_URL_RE.findall("https://my-bucket.s3.amazonaws.com/file.json")
        assert matches == ["https://my-bucket.s3.amazonaws.com/file.json"]

    def test_regional_url(self) -> None:
        matches = S3_URL_RE.findall("https://s3-us-west-2.amazonaws.com/bucket/key")
        assert matches[0].startswith("https://s3-us-west-2.amazonaws.com/")

    def test_protocol_optional(self) -> None:
        # The regex accepts schemeless forms too.
        matches = S3_URL_RE.findall("s3.amazonaws.com/bucket/key")
        assert matches[0].startswith("s3.amazonaws.com/bucket")

    def test_unrelated_url_does_not_match(self) -> None:
        assert S3_URL_RE.findall("https://example.com/foo.txt") == []


class TestLooksLikeTargetResource:
    def test_accepts_js(self) -> None:
        assert _looks_like_target_resource("https://example.com/app.js") is True
        assert _looks_like_target_resource("/static/app.json") is True
        assert _looks_like_target_resource("config.yaml") is True

    def test_rejects_images_and_styles(self) -> None:
        for url in (
            "logo.png",
            "img.jpg",
            "styles.css",
            "font.woff2",
            "data:image/png;base64,...",
            "",
        ):
            assert _looks_like_target_resource(url) is False, url

    def test_rejects_html_root(self) -> None:
        # No interesting extension -> rejected.
        assert _looks_like_target_resource("https://example.com/") is False


class TestNormalizeResourceUrl:
    def test_keeps_absolute_https(self) -> None:
        assert (
            _normalize_resource_url("https://cdn.example.com/a.js", "https://x.com/")
            == "https://cdn.example.com/a.js"
        )

    def test_protocol_relative_url(self) -> None:
        assert (
            _normalize_resource_url("//cdn.example.com/a.js", "https://x.com/page")
            == "https://cdn.example.com/a.js"
        )

    def test_relative_url_resolved_against_base(self) -> None:
        assert (
            _normalize_resource_url("foo/app.js", "https://x.com/dir/")
            == "https://x.com/dir/foo/app.js"
        )

    def test_root_relative_url(self) -> None:
        assert (
            _normalize_resource_url("/app.js", "https://x.com/dir/page")
            == "https://x.com/app.js"
        )

    def test_empty_returns_none(self) -> None:
        assert _normalize_resource_url("", "https://x.com/") is None
        assert _normalize_resource_url("   ", "https://x.com/") is None


class TestScriptSrcParser:
    def test_extracts_script_src(self) -> None:
        parser = _ScriptSrcParser()
        parser.feed(
            '<html><script src="https://cdn.example.com/app.js"></script>'
            '<script src="/other.js"></script></html>'
        )
        assert "https://cdn.example.com/app.js" in parser.resource_refs
        assert "/other.js" in parser.resource_refs

    def test_extracts_link_href_with_resource_extension(self) -> None:
        parser = _ScriptSrcParser()
        parser.feed('<link rel="preload" href="/data.json" />')
        assert "/data.json" in parser.resource_refs

    def test_ignores_link_href_to_css_or_images(self) -> None:
        parser = _ScriptSrcParser()
        parser.feed(
            '<link rel="stylesheet" href="/site.css" />'
            '<img src="/logo.png" />'
        )
        assert parser.resource_refs == []

    def test_ignores_blank_attribute_values(self) -> None:
        parser = _ScriptSrcParser()
        parser.feed('<script src=""></script><script src="   "></script>')
        assert parser.resource_refs == []


class TestExtractBucketCandidatesFromS3Urls:
    def test_extracts_virtual_hosted_bucket(self) -> None:
        urls = ["https://flaws-bucket.s3.amazonaws.com/k.json"]
        out = extract_bucket_candidates_from_s3_urls(urls, target_keyword="flaws")
        assert out == ["flaws-bucket"]

    def test_extracts_path_style_bucket(self) -> None:
        urls = ["https://s3.amazonaws.com/flaws-files/key"]
        out = extract_bucket_candidates_from_s3_urls(urls, target_keyword="flaws")
        assert out == ["flaws-files"]

    def test_extracts_regional_path_style_bucket(self) -> None:
        urls = ["https://s3-us-east-1.amazonaws.com/flaws-region/key"]
        out = extract_bucket_candidates_from_s3_urls(urls, target_keyword="flaws")
        assert out == ["flaws-region"]

    def test_anchor_keyword_filter(self) -> None:
        urls = [
            "https://flaws-data.s3.amazonaws.com/k",
            "https://unrelated-stuff.s3.amazonaws.com/k",
        ]
        out = extract_bucket_candidates_from_s3_urls(urls, target_keyword="flaws")
        assert out == ["flaws-data"]

    def test_aliases_widen_the_filter(self) -> None:
        urls = ["https://acme-prod.s3.amazonaws.com/k"]
        out = extract_bucket_candidates_from_s3_urls(
            urls, target_keyword="flaws", aliases=["acme"]
        )
        assert out == ["acme-prod"]

    def test_no_anchor_returns_all(self) -> None:
        urls = ["https://anything.s3.amazonaws.com/k"]
        out = extract_bucket_candidates_from_s3_urls(urls, target_keyword="")
        assert out == ["anything"]

    def test_empty_input_returns_empty(self) -> None:
        assert extract_bucket_candidates_from_s3_urls([], target_keyword="flaws") == []

    def test_garbage_input_skipped(self) -> None:
        urls = ["", None, "not://a real url"]  # type: ignore[list-item]
        out = extract_bucket_candidates_from_s3_urls(urls, target_keyword="")
        assert out == []


# ---------------------------------------------------------------------------
# Async helpers — _host_resolves_to_wildcard, discover_live_subdomains,
# scrape_s3_urls_from_live_subdomains, scrape_s3_hosts_from_live_subdomains,
# _aio_fetch_text
# ---------------------------------------------------------------------------
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from src.recon.js_scraper import (
    _aio_fetch_text,
    _host_resolves_to_wildcard,
    discover_live_subdomains,
    scrape_s3_hosts_from_live_subdomains,
    scrape_s3_urls_from_live_subdomains,
)


class TestHostResolvesToWildcard:
    @pytest.mark.asyncio
    async def test_returns_false_when_no_wildcards(self) -> None:
        assert await _host_resolves_to_wildcard("api.example.com", frozenset()) is False

    @pytest.mark.asyncio
    async def test_treats_no_record_as_wildcard(self) -> None:
        # A host with no DNS A record is considered dead/wildcard.
        with patch(
            "src.recon.js_scraper.create_aiodns_resolver"
        ), patch(
            "src.recon.js_scraper.resolve_with_retry",
            new=AsyncMock(return_value=None),
        ):
            out = await _host_resolves_to_wildcard(
                "dead.example.com", frozenset({"1.1.1.1"})
            )
        assert out is True

    @pytest.mark.asyncio
    async def test_intersection_with_wildcard_set_detected(self) -> None:
        with patch(
            "src.recon.js_scraper.create_aiodns_resolver"
        ), patch(
            "src.recon.js_scraper.resolve_with_retry",
            new=AsyncMock(return_value=[SimpleNamespace(host="1.1.1.1")]),
        ):
            out = await _host_resolves_to_wildcard(
                "host.example.com", frozenset({"1.1.1.1"})
            )
        assert out is True

    @pytest.mark.asyncio
    async def test_unique_ip_not_wildcard(self) -> None:
        with patch(
            "src.recon.js_scraper.create_aiodns_resolver"
        ), patch(
            "src.recon.js_scraper.resolve_with_retry",
            new=AsyncMock(return_value=[SimpleNamespace(host="9.9.9.9")]),
        ):
            out = await _host_resolves_to_wildcard(
                "host.example.com", frozenset({"1.1.1.1"})
            )
        assert out is False


# Helpers for mocking aiohttp.ClientSession.get
class _FakeResp:
    def __init__(self, status=200, body=b""):
        self.status = status
        self.charset = "utf-8"
        self.content = _FakeContent(body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None


class _FakeContent:
    def __init__(self, body: bytes):
        self.body = body

    async def read(self, n: int) -> bytes:
        return self.body


class _FakeSession:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append(url)
        resp = self.responses.pop(0)
        if isinstance(resp, Exception):
            raise resp
        return resp

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return None


class TestAioFetchText:
    @pytest.mark.asyncio
    async def test_returns_body_for_2xx(self) -> None:
        session = _FakeSession([_FakeResp(200, b"hello")])
        out = await _aio_fetch_text(session, "https://x")
        assert out == "hello"

    @pytest.mark.asyncio
    async def test_returns_empty_for_4xx(self) -> None:
        session = _FakeSession([_FakeResp(404, b"nope")])
        assert await _aio_fetch_text(session, "https://x") == ""

    @pytest.mark.asyncio
    async def test_returns_empty_on_timeout(self) -> None:
        session = _FakeSession([asyncio.TimeoutError()])
        assert await _aio_fetch_text(session, "https://x") == ""

    @pytest.mark.asyncio
    async def test_returns_empty_on_unexpected_exception(self) -> None:
        session = _FakeSession([RuntimeError("boom")])
        assert await _aio_fetch_text(session, "https://x") == ""


class TestDiscoverLiveSubdomains:
    @pytest.mark.asyncio
    async def test_empty_returns_empty(self) -> None:
        assert await discover_live_subdomains([]) == []

    @pytest.mark.asyncio
    async def test_returns_live_hosts(self) -> None:
        # Two subdomains, one alive, one fails both HTTPS and HTTP.
        session = _FakeSession(
            [
                _FakeResp(200),  # alive.example.com — https
                _FakeResp(500),  # dead.example.com — https
                _FakeResp(500),  # dead.example.com — http
            ]
        )
        with patch(
            "src.recon.js_scraper._create_scrape_session", return_value=session
        ):
            out = await discover_live_subdomains(
                ["alive.example.com", "dead.example.com"]
            )
        assert "alive.example.com" in out
        assert "dead.example.com" not in out

    @pytest.mark.asyncio
    async def test_skips_wildcard_hosts(self) -> None:
        session = _FakeSession([_FakeResp(200)])  # would succeed if reached
        with patch(
            "src.recon.js_scraper._create_scrape_session", return_value=session
        ), patch(
            "src.recon.js_scraper._host_resolves_to_wildcard",
            new=AsyncMock(return_value=True),
        ):
            out = await discover_live_subdomains(
                ["wc.example.com"], wildcard_ips=frozenset({"1.1.1.1"})
            )
        assert out == []

    @pytest.mark.asyncio
    async def test_fallback_to_http_when_https_throws(self) -> None:
        import aiohttp

        session = _FakeSession(
            [
                aiohttp.ClientError("tls fail"),  # https fails
                _FakeResp(200),  # http succeeds
            ]
        )
        with patch(
            "src.recon.js_scraper._create_scrape_session", return_value=session
        ):
            out = await discover_live_subdomains(["x.example.com"])
        assert out == ["x.example.com"]


class TestScrapeS3UrlsFromLiveSubdomains:
    @pytest.mark.asyncio
    async def test_empty_returns_empty(self) -> None:
        assert await scrape_s3_urls_from_live_subdomains([]) == []

    @pytest.mark.asyncio
    async def test_extracts_s3_urls_from_html_and_js(self) -> None:
        html = (
            '<html><script src="/app.js"></script>'
            '<link rel="preload" href="/data.json" /></html>'
        )
        js_body = (
            "var bucket = 'https://my-bucket.s3.amazonaws.com/file.json';"
        )
        json_body = "https://other.s3.amazonaws.com/key"
        session = _FakeSession(
            [
                _FakeResp(200, html.encode("utf-8")),  # https HTML page
                _FakeResp(200, js_body.encode("utf-8")),  # /app.js
                _FakeResp(200, json_body.encode("utf-8")),  # /data.json
            ]
        )
        with patch(
            "src.recon.js_scraper._create_scrape_session", return_value=session
        ):
            out = await scrape_s3_urls_from_live_subdomains(["live.example.com"])
        assert any("my-bucket.s3.amazonaws.com" in u for u in out)

    @pytest.mark.asyncio
    async def test_falls_back_to_http_when_https_blank(self) -> None:
        # https returns blank (404), http returns HTML with no s3 URLs.
        session = _FakeSession(
            [
                _FakeResp(404),
                _FakeResp(200, b"<html></html>"),
            ]
        )
        with patch(
            "src.recon.js_scraper._create_scrape_session", return_value=session
        ):
            out = await scrape_s3_urls_from_live_subdomains(["x.example.com"])
        assert out == []

    @pytest.mark.asyncio
    async def test_skips_host_when_both_schemes_blank(self) -> None:
        session = _FakeSession([_FakeResp(404), _FakeResp(404)])
        with patch(
            "src.recon.js_scraper._create_scrape_session", return_value=session
        ):
            out = await scrape_s3_urls_from_live_subdomains(["x.example.com"])
        assert out == []


class TestScrapeS3HostsFromLiveSubdomains:
    @pytest.mark.asyncio
    async def test_collects_hosts_from_urls(self) -> None:
        with patch(
            "src.recon.js_scraper.scrape_s3_urls_from_live_subdomains",
            new=AsyncMock(
                return_value=[
                    "https://my-bucket.s3.amazonaws.com/x",
                    "my-bucket.s3.amazonaws.com/y",  # no scheme
                ]
            ),
        ):
            out = await scrape_s3_hosts_from_live_subdomains(["dummy"])
        assert "my-bucket.s3.amazonaws.com" in out
