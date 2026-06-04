"""Unit tests for src/recon/chaos_client.py.

The Chaos API is wrapped with retry/backoff and normalization. We mock
the httpx.AsyncClient to exercise:
  - missing API key short-circuit
  - empty domain short-circuit
  - 200 happy path (bare labels normalised to FQDNs, de-duped, sorted)
  - 401 auth failure
  - 429 / 5xx retry with backoff then fail
  - transient httpx error then success
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from src.recon import chaos_client
from src.recon.chaos_client import query_chaos_subdomains


def _fake_response(status_code: int, json_body=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_body or {}
    return resp


@asynccontextmanager
async def _fake_async_client_ctx(client_obj):
    yield client_obj


def _patched_async_client(get_side_effect):
    """Patch httpx.AsyncClient to return a context manager whose .get() runs
    *get_side_effect* (either a callable or a list of responses to cycle)."""
    fake_client = MagicMock()
    fake_client.get = AsyncMock(side_effect=get_side_effect)
    cm = _fake_async_client_ctx(fake_client)
    return patch("src.recon.chaos_client.httpx.AsyncClient", return_value=cm), fake_client


class TestQueryChaosSubdomains:
    @pytest.mark.asyncio
    async def test_missing_api_key_returns_empty(self) -> None:
        with patch.object(chaos_client.settings, "chaos_api_key", ""):
            out = await query_chaos_subdomains("example.com")
        assert out == []

    @pytest.mark.asyncio
    async def test_empty_domain_returns_empty(self) -> None:
        out = await query_chaos_subdomains("", api_key="k")
        assert out == []
        out = await query_chaos_subdomains("   ", api_key="k")
        assert out == []

    @pytest.mark.asyncio
    async def test_happy_path_normalises_labels(self) -> None:
        body = {"subdomains": ["api", "  WWW ", "dev.example.com", "", None]}
        responses = [_fake_response(200, body)]
        client_patch, _ = _patched_async_client(responses)
        with client_patch:
            out = await query_chaos_subdomains("example.com", api_key="k")
        # api -> api.example.com, WWW -> www.example.com, dev.example.com unchanged,
        # empty/None dropped, then sorted+deduped.
        assert out == ["api.example.com", "dev.example.com", "www.example.com"]

    @pytest.mark.asyncio
    async def test_dedupes_repeated_subdomains(self) -> None:
        body = {"subdomains": ["api", "api", "API"]}
        client_patch, _ = _patched_async_client([_fake_response(200, body)])
        with client_patch:
            out = await query_chaos_subdomains("example.com", api_key="k")
        assert out == ["api.example.com"]

    @pytest.mark.asyncio
    async def test_401_returns_empty_no_retry(self) -> None:
        client_patch, fake_client = _patched_async_client([_fake_response(401)])
        with client_patch:
            out = await query_chaos_subdomains("example.com", api_key="bad")
        assert out == []
        assert fake_client.get.call_count == 1

    @pytest.mark.asyncio
    async def test_404_returns_empty_no_retry(self) -> None:
        client_patch, fake_client = _patched_async_client([_fake_response(404)])
        with client_patch:
            out = await query_chaos_subdomains("example.com", api_key="k")
        assert out == []
        assert fake_client.get.call_count == 1

    @pytest.mark.asyncio
    async def test_429_then_success(self) -> None:
        body = {"subdomains": ["api"]}
        responses = [_fake_response(429), _fake_response(200, body)]
        client_patch, fake_client = _patched_async_client(responses)
        with client_patch, patch(
            "src.recon.chaos_client.asyncio.sleep", new=AsyncMock()
        ):
            out = await query_chaos_subdomains("example.com", api_key="k", max_retries=3)
        assert out == ["api.example.com"]
        assert fake_client.get.call_count == 2

    @pytest.mark.asyncio
    async def test_500s_give_up_after_max_retries(self) -> None:
        responses = [_fake_response(503)] * 4
        client_patch, fake_client = _patched_async_client(responses)
        with client_patch, patch(
            "src.recon.chaos_client.asyncio.sleep", new=AsyncMock()
        ):
            out = await query_chaos_subdomains("example.com", api_key="k", max_retries=4)
        assert out == []
        assert fake_client.get.call_count == 4

    @pytest.mark.asyncio
    async def test_timeout_then_success(self) -> None:
        body = {"subdomains": ["api"]}
        responses = [httpx.TimeoutException("slow"), _fake_response(200, body)]
        client_patch, fake_client = _patched_async_client(responses)
        with client_patch, patch(
            "src.recon.chaos_client.asyncio.sleep", new=AsyncMock()
        ):
            out = await query_chaos_subdomains("example.com", api_key="k", max_retries=3)
        assert out == ["api.example.com"]
        assert fake_client.get.call_count == 2

    @pytest.mark.asyncio
    async def test_unexpected_exception_returns_empty(self) -> None:
        responses = [RuntimeError("boom")]
        client_patch, _ = _patched_async_client(responses)
        with client_patch:
            out = await query_chaos_subdomains("example.com", api_key="k")
        assert out == []
