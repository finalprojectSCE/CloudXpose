"""Unit tests for src/recon/dns_resolver.py.

The real DNS path is exercised in integration; here we verify the deterministic
input validation, the default wordlist sanity, the SubdomainRecord dataclass,
and the orchestration of _probe_one_subdomain / discover_subdomains_async with
the underlying aiodns calls mocked out.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from src.recon.dns_resolver import (
    DNSResolver,
    SubdomainRecord,
    _default_wordlist,
)


class TestSubdomainRecord:
    def test_default_ip_list_is_empty(self) -> None:
        record = SubdomainRecord(subdomain="api.example.com", provider="AWS")
        assert record.ip_addresses == []
        assert record.cname_target is None

    def test_explicit_ip_addresses_preserved(self) -> None:
        record = SubdomainRecord(
            subdomain="api.example.com", provider="AWS", ip_addresses=["1.2.3.4"]
        )
        assert record.ip_addresses == ["1.2.3.4"]


class TestDefaultWordlist:
    def test_contains_common_admin_prefixes(self) -> None:
        wl = _default_wordlist()
        assert "www" in wl
        assert "api" in wl
        assert "admin" in wl
        assert "staging" in wl

    def test_no_duplicates(self) -> None:
        wl = _default_wordlist()
        assert len(wl) == len(set(wl))

    def test_all_entries_non_empty_strings(self) -> None:
        for w in _default_wordlist():
            assert isinstance(w, str)
            assert w.strip() == w
            assert w != ""


class TestDiscoverSubdomainsAsync:
    @pytest.mark.asyncio
    async def test_empty_domain_returns_empty(self) -> None:
        assert await DNSResolver().discover_subdomains_async("") == []
        assert await DNSResolver().discover_subdomains_async("   ") == []

    @pytest.mark.asyncio
    async def test_empty_wordlist_returns_empty(self) -> None:
        assert await DNSResolver().discover_subdomains_async("example.com", wordlist=[]) == []

    @pytest.mark.asyncio
    async def test_whitespace_only_wordlist_returns_empty(self) -> None:
        assert await DNSResolver().discover_subdomains_async("example.com", wordlist=["", "  "]) == []

    @pytest.mark.asyncio
    async def test_filters_failed_probes(self) -> None:
        resolver = DNSResolver()
        success = SubdomainRecord(subdomain="www.example.com", provider="AWS", ip_addresses=["1.1.1.1"])

        async def fake_probe(self, _resolver, sub, _limiter):
            return success if sub == "www.example.com" else None

        with patch.object(DNSResolver, "_probe_one_subdomain", fake_probe):
            out = await resolver.discover_subdomains_async("example.com", wordlist=["www", "api"])
        assert out == [success]

    @pytest.mark.asyncio
    async def test_exceptions_swallowed(self) -> None:
        resolver = DNSResolver()
        ok = SubdomainRecord(subdomain="api.example.com", provider="Unknown", ip_addresses=["2.2.2.2"])

        async def fake_probe(self, _resolver, sub, _limiter):
            if sub == "boom.example.com":
                raise RuntimeError("dns blew up")
            return ok if sub == "api.example.com" else None

        with patch.object(DNSResolver, "_probe_one_subdomain", fake_probe):
            out = await resolver.discover_subdomains_async("example.com", wordlist=["api", "boom"])
        # Boom is filtered (gather with return_exceptions=True), api survives.
        assert out == [ok]


class TestProbeOneSubdomain:
    @pytest.mark.asyncio
    async def test_returns_none_when_no_a_record(self) -> None:
        resolver = DNSResolver()
        from src.recon.dns_config import RateLimiter

        limiter = RateLimiter(queries_per_second=1000.0)
        with patch(
            "src.recon.dns_resolver.resolve_with_retry",
            new=AsyncMock(return_value=None),
        ):
            res = await resolver._probe_one_subdomain(None, "missing.example.com", limiter)
        assert res is None

    @pytest.mark.asyncio
    async def test_builds_record_when_a_record_present(self) -> None:
        resolver = DNSResolver()
        from src.recon.dns_config import RateLimiter

        limiter = RateLimiter(queries_per_second=1000.0)
        a_records = [SimpleNamespace(host="1.2.3.4")]
        cname_record = SimpleNamespace(cname="d-abc.cloudfront.net.")

        async def fake_retry(_resolver, _name, record_type, **_kwargs):
            return a_records if record_type == "A" else cname_record

        with patch(
            "src.recon.dns_resolver.resolve_with_retry", side_effect=fake_retry
        ), patch(
            "src.recon.dns_resolver.get_cloud_provider", return_value="AWS CloudFront"
        ):
            res = await resolver._probe_one_subdomain(None, "www.example.com", limiter)

        assert isinstance(res, SubdomainRecord)
        assert res.subdomain == "www.example.com"
        assert res.ip_addresses == ["1.2.3.4"]
        assert res.cname_target == "d-abc.cloudfront.net"
        assert res.provider == "AWS CloudFront"

    @pytest.mark.asyncio
    async def test_provider_defaults_to_unknown_without_cname(self) -> None:
        resolver = DNSResolver()
        from src.recon.dns_config import RateLimiter

        limiter = RateLimiter(queries_per_second=1000.0)
        a_records = [SimpleNamespace(host="1.2.3.4")]

        async def fake_retry(_resolver, _name, record_type, **_kwargs):
            return a_records if record_type == "A" else None

        with patch(
            "src.recon.dns_resolver.resolve_with_retry", side_effect=fake_retry
        ):
            res = await resolver._probe_one_subdomain(None, "www.example.com", limiter)

        assert res is not None
        assert res.provider == "Unknown"
        assert res.cname_target is None
