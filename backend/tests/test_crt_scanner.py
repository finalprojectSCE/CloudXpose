"""Unit tests for src/scan/crt_scanner.py.

Covers the pure parsing helpers (_normalize_subdomain, _parse_crt_entries,
_safe_parse_json, _map_provider_from_cname) plus the HTTP retry/backoff
contract of query_crtsh_subdomains with httpx mocked out.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from src.scan.crt_scanner import (
    KNOWN_CLOUD_CNAME_INDICATORS,
    _map_provider_from_cname,
    _normalize_subdomain,
    _parse_crt_entries,
    _safe_parse_json,
    query_crtsh_subdomains,
)


# ---------------------------------------------------------------------------
# _normalize_subdomain
# ---------------------------------------------------------------------------
class TestNormalizeSubdomain:
    def test_lowercases_and_trims(self) -> None:
        assert _normalize_subdomain("  WWW.Example.COM  ", "example.com") == "www.example.com"

    def test_strips_trailing_dot(self) -> None:
        assert _normalize_subdomain("api.example.com.", "example.com") == "api.example.com"

    def test_strips_wildcard_prefix(self) -> None:
        assert _normalize_subdomain("*.example.com", "example.com") == "example.com"

    def test_rejects_embedded_asterisk(self) -> None:
        assert _normalize_subdomain("foo.*.bar.example.com", "example.com") is None

    def test_rejects_out_of_scope(self) -> None:
        assert _normalize_subdomain("example.com.evil.com", "example.com") is None

    def test_rejects_empty(self) -> None:
        assert _normalize_subdomain("", "example.com") is None
        assert _normalize_subdomain("   ", "example.com") is None


# ---------------------------------------------------------------------------
# _parse_crt_entries
# ---------------------------------------------------------------------------
class TestParseCrtEntries:
    def test_non_list_returns_empty(self) -> None:
        assert _parse_crt_entries(None, "example.com") == []
        assert _parse_crt_entries({"name_value": "api.example.com"}, "example.com") == []

    def test_extracts_and_dedupes(self) -> None:
        payload = [
            {"name_value": "api.example.com"},
            {"name_value": "API.example.com"},  # case dup
            {"name_value": "static.example.com\nwww.example.com"},  # multi-line
            {"name_value": "*.example.com"},
            {"name_value": "out-of-scope.foo.com"},
        ]
        out = _parse_crt_entries(payload, "example.com")
        assert out == [
            "api.example.com",
            "example.com",
            "static.example.com",
            "www.example.com",
        ]

    def test_handles_invalid_row_shapes(self) -> None:
        payload = [
            "not-a-dict",
            {"name_value": ""},
            {},  # missing name_value
            {"name_value": "api.example.com"},
        ]
        assert _parse_crt_entries(payload, "example.com") == ["api.example.com"]


# ---------------------------------------------------------------------------
# _safe_parse_json
# ---------------------------------------------------------------------------
class TestSafeParseJson:
    def test_parses_valid_json_array(self) -> None:
        assert _safe_parse_json('[{"a": 1}]') == [{"a": 1}]

    def test_empty_text_returns_empty_list(self) -> None:
        assert _safe_parse_json("") == []
        assert _safe_parse_json("   ") == []

    def test_single_object_returned_as_dict(self) -> None:
        # Valid JSON: parsed as the dict itself; downstream _parse_crt_entries
        # filters non-list inputs.
        assert _safe_parse_json('{"a": 1}') == {"a": 1}

    def test_unparseable_returns_empty(self) -> None:
        assert _safe_parse_json("totally invalid #$%^") == []


# ---------------------------------------------------------------------------
# _map_provider_from_cname
# ---------------------------------------------------------------------------
class TestMapProviderFromCname:
    def test_aws_cname(self) -> None:
        assert _map_provider_from_cname("bucket.s3.amazonaws.com") == "AWS"
        assert _map_provider_from_cname("d123abc.cloudfront.net") == "AWS"

    def test_azure_cname(self) -> None:
        assert _map_provider_from_cname("data.blob.core.windows.net") == "Azure"
        assert _map_provider_from_cname("app.azureedge.net") == "Azure"

    def test_gcp_cname(self) -> None:
        assert _map_provider_from_cname("bucket.storage.googleapis.com") == "GCP"

    def test_unknown_provider_returns_none(self) -> None:
        assert _map_provider_from_cname("some.cloudflare.net") is None
        assert _map_provider_from_cname("") is None

    def test_all_known_indicators_resolve(self) -> None:
        for provider, indicators in KNOWN_CLOUD_CNAME_INDICATORS.items():
            for ind in indicators:
                assert _map_provider_from_cname(f"x.{ind}") == provider


# ---------------------------------------------------------------------------
# query_crtsh_subdomains
# ---------------------------------------------------------------------------
def _fake_response(status_code: int, text: str = ""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.raise_for_status = MagicMock()
    return resp


@asynccontextmanager
async def _fake_async_client_ctx(client_obj):
    yield client_obj


def _patched_async_client(get_side_effect):
    fake_client = MagicMock()
    fake_client.get = AsyncMock(side_effect=get_side_effect)
    cm = _fake_async_client_ctx(fake_client)
    return patch("src.scan.crt_scanner.httpx.AsyncClient", return_value=cm), fake_client


class TestQueryCrtshSubdomains:
    @pytest.mark.asyncio
    async def test_empty_domain_returns_empty(self) -> None:
        assert await query_crtsh_subdomains("") == []

    @pytest.mark.asyncio
    async def test_happy_path_parses_response(self) -> None:
        body = '[{"name_value": "api.example.com"}, {"name_value": "www.example.com"}]'
        client_patch, _ = _patched_async_client([_fake_response(200, body)])
        with client_patch:
            out = await query_crtsh_subdomains("example.com")
        assert out == ["api.example.com", "www.example.com"]

    @pytest.mark.asyncio
    async def test_429_then_success(self) -> None:
        body = '[{"name_value": "api.example.com"}]'
        responses = [_fake_response(429), _fake_response(200, body)]
        client_patch, fake_client = _patched_async_client(responses)
        with client_patch, patch(
            "src.scan.crt_scanner.asyncio.sleep", new=AsyncMock()
        ):
            out = await query_crtsh_subdomains("example.com", max_retries=3)
        assert out == ["api.example.com"]
        assert fake_client.get.call_count == 2

    @pytest.mark.asyncio
    async def test_5xx_exhausts_retries(self) -> None:
        responses = [_fake_response(503)] * 3
        client_patch, fake_client = _patched_async_client(responses)
        with client_patch, patch(
            "src.scan.crt_scanner.asyncio.sleep", new=AsyncMock()
        ):
            out = await query_crtsh_subdomains("example.com", max_retries=3)
        assert out == []
        assert fake_client.get.call_count == 3

    @pytest.mark.asyncio
    async def test_timeout_then_success(self) -> None:
        body = '[{"name_value": "api.example.com"}]'
        responses = [httpx.TimeoutException("slow"), _fake_response(200, body)]
        client_patch, fake_client = _patched_async_client(responses)
        with client_patch, patch(
            "src.scan.crt_scanner.asyncio.sleep", new=AsyncMock()
        ):
            out = await query_crtsh_subdomains("example.com", max_retries=3)
        assert out == ["api.example.com"]
        assert fake_client.get.call_count == 2

    @pytest.mark.asyncio
    async def test_unexpected_exception_returns_empty(self) -> None:
        responses = [RuntimeError("boom")]
        client_patch, _ = _patched_async_client(responses)
        with client_patch:
            out = await query_crtsh_subdomains("example.com")
        assert out == []

    @pytest.mark.asyncio
    async def test_domain_normalization(self) -> None:
        body = "[]"
        client_patch, fake_client = _patched_async_client([_fake_response(200, body)])
        with client_patch:
            await query_crtsh_subdomains("  .Example.COM  ")
        params = fake_client.get.call_args.kwargs["params"]
        assert params["q"] == "%.example.com"
