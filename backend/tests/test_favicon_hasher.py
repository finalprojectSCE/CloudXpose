"""Unit tests for src/recon/favicon_hasher.py.

Covers the Shodan favicon-hash workflow: hash reproducibility against the
public Shodan algorithm, public IP filtering, and the discover_origin_ips
orchestration with both the favicon fetcher and Shodan client mocked.
"""
from __future__ import annotations

import base64
from unittest.mock import AsyncMock, patch

import mmh3
import pytest

from src.recon import favicon_hasher
from src.recon.favicon_hasher import (
    FaviconOriginResult,
    _compute_favicon_mmh3,
    _is_public_ipv4,
    discover_origin_ips_via_favicon,
)


class TestComputeFaviconMmh3:
    def test_matches_shodan_algorithm(self) -> None:
        # Shodan's documented algorithm: mmh3.hash(base64.encodebytes(raw_bytes)).
        raw = b"\x89PNG\r\n\x1a\nfake-favicon-payload"
        expected = mmh3.hash(base64.encodebytes(raw))
        assert _compute_favicon_mmh3(raw) == expected

    def test_deterministic_for_same_bytes(self) -> None:
        raw = b"deterministic"
        assert _compute_favicon_mmh3(raw) == _compute_favicon_mmh3(raw)

    def test_distinct_inputs_produce_distinct_hashes(self) -> None:
        # Collision possible, but vanishingly unlikely for these short strings.
        assert _compute_favicon_mmh3(b"one") != _compute_favicon_mmh3(b"two")

    def test_returns_int(self) -> None:
        assert isinstance(_compute_favicon_mmh3(b"x"), int)


class TestIsPublicIpv4:
    @pytest.mark.parametrize(
        "ip,expected",
        [
            ("8.8.8.8", True),
            ("1.1.1.1", True),
            ("104.16.0.1", True),  # Cloudflare-ish but globally routable
            ("10.0.0.1", False),  # private
            ("192.168.1.1", False),  # private
            ("127.0.0.1", False),  # loopback
            ("169.254.1.1", False),  # link-local
            ("::1", False),  # IPv6 loopback — not IPv4
            ("2001:db8::1", False),  # IPv6
            ("not-an-ip", False),
            ("", False),
        ],
    )
    def test_classification(self, ip, expected) -> None:
        assert _is_public_ipv4(ip) is expected


class TestDiscoverOriginIpsViaFavicon:
    @pytest.mark.asyncio
    async def test_empty_domain_returns_error(self) -> None:
        out = await discover_origin_ips_via_favicon("")
        assert isinstance(out, FaviconOriginResult)
        assert out.error == "Empty domain"
        assert out.candidate_origin_ips == []

    @pytest.mark.asyncio
    async def test_missing_api_key_returns_error(self) -> None:
        with patch.object(favicon_hasher.settings, "shodan_api_key", ""):
            out = await discover_origin_ips_via_favicon("example.com")
        assert out.error and "Shodan API key" in out.error
        assert out.candidate_origin_ips == []

    @pytest.mark.asyncio
    async def test_favicon_fetch_failure(self) -> None:
        with patch(
            "src.recon.favicon_hasher._fetch_favicon",
            new=AsyncMock(return_value=None),
        ):
            out = await discover_origin_ips_via_favicon(
                "example.com", shodan_api_key="key"
            )
        assert out.error and "Could not fetch favicon" in out.error

    @pytest.mark.asyncio
    async def test_full_pipeline_success(self) -> None:
        raw = b"fake-favicon"
        expected_hash = _compute_favicon_mmh3(raw)
        with patch(
            "src.recon.favicon_hasher._fetch_favicon",
            new=AsyncMock(return_value=raw),
        ), patch(
            "src.recon.favicon_hasher._query_shodan_favicon",
            new=AsyncMock(return_value=["8.8.8.8", "1.1.1.1"]),
        ) as mock_shodan:
            out = await discover_origin_ips_via_favicon(
                "example.com", shodan_api_key="key"
            )
        assert out.favicon_hash == expected_hash
        assert out.favicon_url == "https://example.com/favicon.ico"
        assert out.candidate_origin_ips == ["8.8.8.8", "1.1.1.1"]
        assert out.shodan_total_results == 2
        assert out.error is None
        # Shodan was called with the correct (hash, key) pair.
        mock_shodan.assert_awaited_once_with(expected_hash, "key")

    @pytest.mark.asyncio
    async def test_domain_normalization(self) -> None:
        raw = b"icon"
        with patch(
            "src.recon.favicon_hasher._fetch_favicon",
            new=AsyncMock(return_value=raw),
        ) as mock_fetch, patch(
            "src.recon.favicon_hasher._query_shodan_favicon",
            new=AsyncMock(return_value=[]),
        ):
            await discover_origin_ips_via_favicon(
                "  Example.COM. ", shodan_api_key="key"
            )
        mock_fetch.assert_awaited_once_with("example.com")


# ---------------------------------------------------------------------------
# _fetch_favicon — direct tests with httpx mocked
# ---------------------------------------------------------------------------
from contextlib import asynccontextmanager
from unittest.mock import MagicMock

import httpx

from src.recon.favicon_hasher import _fetch_favicon, _query_shodan_favicon


@asynccontextmanager
async def _fake_client_ctx(client_obj):
    yield client_obj


def _patched_httpx_client(get_side_effect):
    fake_client = MagicMock()
    fake_client.get = AsyncMock(side_effect=get_side_effect)
    cm = _fake_client_ctx(fake_client)
    return patch("src.recon.favicon_hasher.httpx.AsyncClient", return_value=cm), fake_client


def _fake_response(status_code: int, content: bytes = b""):
    resp = MagicMock()
    resp.status_code = status_code
    resp.content = content
    return resp


class TestFetchFavicon:
    @pytest.mark.asyncio
    async def test_returns_content_on_first_success(self) -> None:
        responses = [_fake_response(200, b"PNGFAKE")]
        client_patch, fake_client = _patched_httpx_client(responses)
        with client_patch:
            out = await _fetch_favicon("example.com")
        assert out == b"PNGFAKE"
        assert fake_client.get.call_count == 1

    @pytest.mark.asyncio
    async def test_skips_404_and_tries_next(self) -> None:
        responses = [_fake_response(404), _fake_response(200, b"FOUND")]
        client_patch, fake_client = _patched_httpx_client(responses)
        with client_patch:
            out = await _fetch_favicon("example.com")
        assert out == b"FOUND"
        assert fake_client.get.call_count == 2

    @pytest.mark.asyncio
    async def test_skips_empty_body(self) -> None:
        # 200 with empty bytes should not be accepted.
        responses = [_fake_response(200, b""), _fake_response(200, b"DATA")]
        client_patch, fake_client = _patched_httpx_client(responses)
        with client_patch:
            out = await _fetch_favicon("example.com")
        assert out == b"DATA"

    @pytest.mark.asyncio
    async def test_returns_none_when_all_urls_fail(self) -> None:
        responses = [_fake_response(404)] * 5
        client_patch, _ = _patched_httpx_client(responses)
        with client_patch:
            out = await _fetch_favicon("example.com")
        assert out is None

    @pytest.mark.asyncio
    async def test_swallow_timeout_exception(self) -> None:
        responses = [httpx.TimeoutException("slow"), _fake_response(200, b"X")]
        client_patch, _ = _patched_httpx_client(responses)
        with client_patch:
            out = await _fetch_favicon("example.com")
        assert out == b"X"

    @pytest.mark.asyncio
    async def test_swallow_arbitrary_exception(self) -> None:
        responses = [RuntimeError("boom"), _fake_response(200, b"OK")]
        client_patch, _ = _patched_httpx_client(responses)
        with client_patch:
            out = await _fetch_favicon("example.com")
        assert out == b"OK"

    @pytest.mark.asyncio
    async def test_www_variant_added_when_target_not_prefixed(self) -> None:
        # Three URLs tried: https, http, https://www.X
        responses = [_fake_response(404), _fake_response(404), _fake_response(200, b"WWW")]
        client_patch, fake_client = _patched_httpx_client(responses)
        with client_patch:
            out = await _fetch_favicon("example.com")
        assert out == b"WWW"
        urls = [call.args[0] for call in fake_client.get.call_args_list]
        assert any("https://www.example.com/favicon.ico" in u for u in urls)


# ---------------------------------------------------------------------------
# _query_shodan_favicon — direct tests with httpx mocked
# ---------------------------------------------------------------------------
def _fake_shodan_response(status_code: int, data=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = data or {}
    return resp


class TestQueryShodanFavicon:
    @pytest.mark.asyncio
    async def test_happy_path_returns_unique_public_ips(self) -> None:
        body = {
            "matches": [
                {"ip_str": "8.8.8.8"},
                {"ip_str": "8.8.8.8"},  # duplicate
                {"ip_str": "10.0.0.1"},  # private — filtered
                {"ip_str": "1.1.1.1"},
                {"ip_str": ""},
            ]
        }
        client_patch, _ = _patched_httpx_client([_fake_shodan_response(200, body)])
        with client_patch:
            out = await _query_shodan_favicon(12345, "k")
        assert out == ["1.1.1.1", "8.8.8.8"]

    @pytest.mark.asyncio
    async def test_401_returns_empty_no_retry(self) -> None:
        client_patch, fake_client = _patched_httpx_client([_fake_shodan_response(401)])
        with client_patch:
            out = await _query_shodan_favicon(1, "bad")
        assert out == []
        assert fake_client.get.call_count == 1

    @pytest.mark.asyncio
    async def test_404_returns_empty_no_retry(self) -> None:
        client_patch, fake_client = _patched_httpx_client([_fake_shodan_response(404)])
        with client_patch:
            out = await _query_shodan_favicon(1, "k")
        assert out == []
        assert fake_client.get.call_count == 1

    @pytest.mark.asyncio
    async def test_429_then_success(self) -> None:
        body = {"matches": [{"ip_str": "8.8.8.8"}]}
        responses = [_fake_shodan_response(429), _fake_shodan_response(200, body)]
        client_patch, fake_client = _patched_httpx_client(responses)
        with client_patch, patch(
            "src.recon.favicon_hasher.asyncio.sleep", new=AsyncMock()
        ):
            out = await _query_shodan_favicon(1, "k")
        assert out == ["8.8.8.8"]
        assert fake_client.get.call_count == 2

    @pytest.mark.asyncio
    async def test_5xx_exhausts_retries(self) -> None:
        responses = [_fake_shodan_response(503)] * 3
        client_patch, fake_client = _patched_httpx_client(responses)
        with client_patch, patch(
            "src.recon.favicon_hasher.asyncio.sleep", new=AsyncMock()
        ):
            out = await _query_shodan_favicon(1, "k")
        assert out == []
        assert fake_client.get.call_count == 3

    @pytest.mark.asyncio
    async def test_timeout_then_success(self) -> None:
        body = {"matches": [{"ip_str": "1.1.1.1"}]}
        responses = [httpx.TimeoutException("slow"), _fake_shodan_response(200, body)]
        client_patch, _ = _patched_httpx_client(responses)
        with client_patch, patch(
            "src.recon.favicon_hasher.asyncio.sleep", new=AsyncMock()
        ):
            out = await _query_shodan_favicon(1, "k")
        assert out == ["1.1.1.1"]

    @pytest.mark.asyncio
    async def test_unexpected_exception_returns_empty(self) -> None:
        responses = [RuntimeError("nope")]
        client_patch, _ = _patched_httpx_client(responses)
        with client_patch:
            out = await _query_shodan_favicon(1, "k")
        assert out == []
