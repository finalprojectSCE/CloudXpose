"""
Intelligent DNS Reconnaissance Module (aiodns / c-ares backend).

Uses custom public DNS resolvers (8.8.8.8, 1.1.1.1, 9.9.9.9, etc.)
with round-robin distribution, rate limiting, and retry with exponential backoff.
DNS-only: no HTTP wildcard filtering — that is handled by Stage 5.
"""
from __future__ import annotations

import asyncio
from typing import List, Dict, Optional
from dataclasses import dataclass

import aiodns

from ..config import get_cloud_provider
from .dns_config import (
    DNS_CONCURRENCY,
    DNS_QUERY_TIMEOUT,
    RateLimiter,
    create_aiodns_resolver,
    resolve_with_retry,
)


@dataclass
class SubdomainRecord:
    subdomain: str
    provider: str
    cname_target: Optional[str] = None
    ip_addresses: List[str] = None

    def __post_init__(self):
        if self.ip_addresses is None:
            self.ip_addresses = []


class DNSResolver:
    """DNS resolver with CNAME analysis for cloud asset detection."""

    def __init__(self, timeout: float = None, concurrency: int = None):
        self.timeout = timeout or DNS_QUERY_TIMEOUT
        self.concurrency = concurrency or DNS_CONCURRENCY

    async def _probe_one_subdomain(
        self,
        resolver: aiodns.DNSResolver,
        subdomain: str,
        limiter: RateLimiter,
    ) -> Optional[SubdomainRecord]:
        await limiter.acquire()
        try:
            a_result = await resolve_with_retry(resolver, subdomain, "A")
            if not a_result:
                return None
            ip_addresses = [r.host for r in a_result]
            if not ip_addresses:
                return None

            cname_result = await resolve_with_retry(resolver, subdomain, "CNAME")
            cname_target = None
            if cname_result:
                cname_target = str(cname_result.cname).rstrip(".")
            provider = get_cloud_provider(cname_target) if cname_target else None
            return SubdomainRecord(
                subdomain=subdomain,
                provider=provider or "Unknown",
                cname_target=cname_target,
                ip_addresses=ip_addresses,
            )
        finally:
            limiter.release()

    async def discover_subdomains_async(
        self,
        domain: str,
        wordlist: Optional[List[str]] = None,
    ) -> List[SubdomainRecord]:
        domain = (domain or "").lower().strip()
        if not domain:
            return []

        if wordlist is None:
            wordlist = _default_wordlist()

        if not wordlist or not isinstance(wordlist, list):
            return []

        validated = [w.strip() for w in wordlist if w and w.strip()]
        if not validated:
            return []

        resolver = create_aiodns_resolver(timeout=self.timeout)
        limiter = RateLimiter(queries_per_second=80.0)
        candidates = [f"{prefix}.{domain}" for prefix in validated]

        tasks = [
            self._probe_one_subdomain(resolver, sub, limiter)
            for sub in candidates
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)

        discovered: List[SubdomainRecord] = []
        for r in results:
            if isinstance(r, SubdomainRecord):
                discovered.append(r)
        return discovered


def _default_wordlist() -> List[str]:
    return [
        "www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1",
        "webdisk", "ns2", "cpanel", "whm", "autodiscover", "autoconfig",
        "m", "imap", "test", "ns", "blog", "pop3", "dev", "www2", "admin",
        "forum", "news", "vpn", "ns3", "mail2", "new", "mysql", "old",
        "lists", "support", "mobile", "mx", "static", "docs", "beta",
        "shop", "sql", "secure", "demo", "cp", "calendar", "wiki", "web",
        "media", "email", "images", "img", "www1", "intranet", "portal",
        "video", "sip", "dns2", "api", "cdn", "stats", "dns1", "ns4",
        "www3", "dns", "search", "staging", "server", "mx1", "chat",
        "wap", "my", "svn", "mail1", "sites", "proxy", "ads", "host",
        "crm", "cms", "backup", "mx2", "static1", "mysql2", "firewall",
        "fonts", "api1", "devel", "smtp2", "api2", "adm", "ads1",
        "app", "app1", "reseller", "hidden", "server1", "pub", "secure2",
        "demo1", "vps", "ns5", "blog1", "cloud", "test1", "ns6", "dns3",
        "origin", "images1", "m1", "gw", "www4", "web1", "smtp1", "cdn1",
        "origin-www", "dev1", "s1", "cache", "ns7", "www5", "cdn2",
        "ad", "adserver", "adm1", "admin1", "assets", "assets1",
        "backup1", "beta1", "blog2", "cache1", "cdn3", "dev2", "dns4",
        "email1", "ftp1", "gateway", "git", "git1", "gitlab", "gitlab1",
        "grafana", "grafana1", "jenkins", "jenkins1", "kibana", "kibana1",
        "logs", "logs1", "monitoring", "monitoring1", "prometheus",
        "prometheus1", "redis", "redis1", "staging1", "status", "status1",
        "storage", "storage1", "vault", "vault1", "vpn1", "web2", "wiki1",
        "level1", "level2", "level3", "level4", "level5", "level6",
        "stage1", "stage2", "test2",
    ]


def resolve_domain(domain: str, wordlist: Optional[List[str]] = None) -> List[Dict]:
    resolver = DNSResolver()
    records = asyncio.run(resolver.discover_subdomains_async(domain, wordlist))
    return [
        {
            "subdomain": record.subdomain,
            "provider": record.provider,
            "cname_target": record.cname_target,
            "ip_addresses": record.ip_addresses,
        }
        for record in records
    ]
