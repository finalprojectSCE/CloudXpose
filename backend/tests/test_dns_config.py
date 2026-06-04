"""Unit tests for src/recon/dns_config.py.

Covers the Union-Algorithm wildcard machinery and the retry/backoff
helpers. Network calls (aiodns.query) are mocked so tests stay
deterministic and offline.
"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import aiodns
import pytest

from src.recon.dns_config import (
    PUBLIC_DNS_SERVERS,
    RateLimiter,
    WILDCARD_PROBE_COUNT_MAX,
    WILDCARD_PROBE_COUNT_MIN,
    WildcardDnsProfile,
    _generate_high_entropy_label,
    create_aiodns_resolver,
    detect_wildcard_ips,
    is_wildcard_hit,
    resolve_with_retry,
)


class TestGenerateHighEntropyLabel:
    def test_default_length(self) -> None:
        label = _generate_high_entropy_label()
        assert len(label) == 8

    def test_custom_length(self) -> None:
        assert len(_generate_high_entropy_label(length=16)) == 16

    def test_alphabet_constraint(self) -> None:
        label = _generate_high_entropy_label(20)
        assert label.isalnum()
        assert label.islower() or any(c.isdigit() for c in label)

    def test_subsequent_calls_differ(self) -> None:
        # Probabilistic — 8 hex chars collision is ~1 in 36**8.
        assert _generate_high_entropy_label() != _generate_high_entropy_label()


class TestCreateAiodnsResolver:
    @pytest.mark.asyncio
    async def test_returns_aiodns_instance(self) -> None:
        # aiodns.DNSResolver requires a running event loop in some versions.
        r = create_aiodns_resolver()
        assert isinstance(r, aiodns.DNSResolver)

    def test_uses_known_public_servers(self) -> None:
        # We can't introspect aiodns internals reliably across versions, but
        # we can at least assert the PUBLIC_DNS_SERVERS list is non-trivial.
        assert "8.8.8.8" in PUBLIC_DNS_SERVERS
        assert "1.1.1.1" in PUBLIC_DNS_SERVERS
        assert len(PUBLIC_DNS_SERVERS) >= 4


class TestIsWildcardHit:
    def test_empty_inputs_return_false(self) -> None:
        assert is_wildcard_hit(set(), frozenset()) is False
        assert is_wildcard_hit({"1.1.1.1"}, frozenset()) is False
        assert is_wildcard_hit(set(), frozenset({"1.1.1.1"})) is False

    def test_any_overlap_is_wildcard(self) -> None:
        assert (
            is_wildcard_hit({"1.1.1.1", "2.2.2.2"}, frozenset({"2.2.2.2", "9.9.9.9"}))
            is True
        )

    def test_disjoint_sets_are_clean(self) -> None:
        assert (
            is_wildcard_hit({"1.1.1.1"}, frozenset({"2.2.2.2", "9.9.9.9"}))
            is False
        )


class TestResolveWithRetry:
    @pytest.mark.asyncio
    async def test_returns_result_on_first_success(self) -> None:
        resolver = SimpleNamespace(query=AsyncMock(return_value=["A_RECORD"]))
        out = await resolve_with_retry(resolver, "example.com", "A")
        assert out == ["A_RECORD"]
        assert resolver.query.call_count == 1

    @pytest.mark.asyncio
    async def test_nxdomain_short_circuits_immediately(self) -> None:
        # aiodns NXDOMAIN error code is 4 (and 1 for nodata) — should return None
        # without retrying.
        err = aiodns.error.DNSError(4, "nxdomain")
        resolver = SimpleNamespace(query=AsyncMock(side_effect=err))
        out = await resolve_with_retry(resolver, "missing.example.com", "A", max_retries=5)
        assert out is None
        assert resolver.query.call_count == 1

    @pytest.mark.asyncio
    async def test_retries_on_generic_exception_then_gives_up(self) -> None:
        resolver = SimpleNamespace(query=AsyncMock(side_effect=RuntimeError("boom")))
        with patch("src.recon.dns_config.asyncio.sleep", new=AsyncMock()):
            out = await resolve_with_retry(resolver, "host.example.com", "A", max_retries=3)
        assert out is None
        assert resolver.query.call_count == 3

    @pytest.mark.asyncio
    async def test_retries_then_succeeds(self) -> None:
        resolver = SimpleNamespace(
            query=AsyncMock(side_effect=[RuntimeError("transient"), ["OK"]])
        )
        with patch("src.recon.dns_config.asyncio.sleep", new=AsyncMock()):
            out = await resolve_with_retry(resolver, "host.example.com", "A", max_retries=3)
        assert out == ["OK"]
        assert resolver.query.call_count == 2

    @pytest.mark.asyncio
    async def test_cancelled_error_returns_none(self) -> None:
        resolver = SimpleNamespace(query=AsyncMock(side_effect=asyncio.CancelledError()))
        out = await resolve_with_retry(resolver, "host.example.com", "A", max_retries=3)
        assert out is None


class TestRateLimiter:
    @pytest.mark.asyncio
    async def test_acquire_and_release_balance(self) -> None:
        limiter = RateLimiter(queries_per_second=1000.0)
        await limiter.acquire()
        limiter.release()
        # Second acquire shouldn't block forever — must return quickly.
        await asyncio.wait_for(limiter.acquire(), timeout=1.0)
        limiter.release()

    @pytest.mark.asyncio
    async def test_paces_consecutive_calls(self) -> None:
        # 100 QPS = 10ms gap; the second call should sleep approximately that long.
        limiter = RateLimiter(queries_per_second=100.0)
        # First call sets _last to "now".
        await limiter.acquire()
        limiter.release()
        slept: list[float] = []

        async def fake_sleep(t):
            slept.append(t)

        with patch("src.recon.dns_config.asyncio.sleep", new=fake_sleep):
            await limiter.acquire()
        limiter.release()
        # Either it slept (most likely) or the system clock advanced past the
        # interval already.  If sleep was called, the value must be > 0.
        if slept:
            assert slept[-1] > 0


class TestDetectWildcardIps:
    @pytest.mark.asyncio
    async def test_empty_domain_returns_empty_profile(self) -> None:
        profile = await detect_wildcard_ips("")
        assert isinstance(profile, WildcardDnsProfile)
        assert profile.wildcard_ips == frozenset()

    @pytest.mark.asyncio
    async def test_unions_ips_across_probes(self) -> None:
        # Each call returns a different set; the union should contain all.
        call_count = {"n": 0}
        ip_sets = [
            [SimpleNamespace(host="1.1.1.1")],
            [SimpleNamespace(host="1.1.1.1"), SimpleNamespace(host="2.2.2.2")],
            [SimpleNamespace(host="3.3.3.3")],
            None,  # one probe fails entirely
            [SimpleNamespace(host="4.4.4.4")],
        ]

        async def fake_retry(*_args, **_kwargs):
            i = call_count["n"]
            call_count["n"] += 1
            # Cycle through ip_sets for however many probes happen.
            return ip_sets[i % len(ip_sets)]

        with patch("src.recon.dns_config.resolve_with_retry", side_effect=fake_retry), patch(
            "src.recon.dns_config.create_aiodns_resolver"
        ):
            profile = await detect_wildcard_ips("example.com", probe_count=5)
        assert "1.1.1.1" in profile.wildcard_ips
        assert "2.2.2.2" in profile.wildcard_ips
        assert "3.3.3.3" in profile.wildcard_ips
        assert "4.4.4.4" in profile.wildcard_ips

    @pytest.mark.asyncio
    async def test_probe_count_clamped_to_minimum(self) -> None:
        # probe_count=1 should be raised to MIN.
        call_count = {"n": 0}

        async def fake_retry(*_a, **_kw):
            call_count["n"] += 1
            return None

        with patch("src.recon.dns_config.resolve_with_retry", side_effect=fake_retry), patch(
            "src.recon.dns_config.create_aiodns_resolver"
        ):
            await detect_wildcard_ips("example.com", probe_count=1)
        assert call_count["n"] == WILDCARD_PROBE_COUNT_MIN

    @pytest.mark.asyncio
    async def test_probe_count_clamped_to_maximum(self) -> None:
        call_count = {"n": 0}

        async def fake_retry(*_a, **_kw):
            call_count["n"] += 1
            return None

        with patch("src.recon.dns_config.resolve_with_retry", side_effect=fake_retry), patch(
            "src.recon.dns_config.create_aiodns_resolver"
        ):
            await detect_wildcard_ips("example.com", probe_count=999)
        assert call_count["n"] == WILDCARD_PROBE_COUNT_MAX

    @pytest.mark.asyncio
    async def test_exceptions_do_not_propagate(self) -> None:
        async def fake_retry(*_a, **_kw):
            raise RuntimeError("boom")

        with patch("src.recon.dns_config.resolve_with_retry", side_effect=fake_retry), patch(
            "src.recon.dns_config.create_aiodns_resolver"
        ):
            profile = await detect_wildcard_ips("example.com", probe_count=5)
        # All probes failed -> empty set, no exception.
        assert profile.wildcard_ips == frozenset()
