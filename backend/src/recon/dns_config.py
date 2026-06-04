"""Shared DNS configuration: custom resolvers, rate limiting, retry logic, wildcard IP detection.

DNS-only approach: detects wildcard IPs but does NOT perform HTTP fingerprinting.
All HTTP probing is deferred to Stage 5 where requests go directly to cloud
providers (AWS/GCP), bypassing the target's Cloudflare WAF entirely.

UNION ALGORITHM (Stage 2 upgrade):
    Cloudflare and similar CDNs use Round-Robin DNS, so resolving a single
    random subdomain will only see a *subset* of their Anycast IPs.
    To build the complete wildcard signature we generate 5-10 high-entropy
    random labels, resolve each one, and take the mathematical UNION of
    every IP address returned.  During the wordlist phase, a subdomain's
    resolved IP set is tested via ``ips.intersection(wildcard_ips)``; if
    the intersection is non-empty the host is discarded as a false positive.
"""
from __future__ import annotations

import asyncio
import random
import secrets
import string
import uuid
from dataclasses import dataclass
from typing import FrozenSet, List, Optional, Set

import aiodns

PUBLIC_DNS_SERVERS = [
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
]

DNS_CONCURRENCY = 30
DNS_QUERY_TIMEOUT = 5.0
DNS_MAX_RETRIES = 3
DNS_BACKOFF_BASE = 0.5

WILDCARD_PROBE_COUNT_MIN = 5
WILDCARD_PROBE_COUNT_MAX = 10


def _generate_high_entropy_label(length: int = 8) -> str:
    """Generate a random label like ``x8f9q2m`` unlikely to match any real record."""
    alphabet = string.ascii_lowercase + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def create_aiodns_resolver(timeout: float = DNS_QUERY_TIMEOUT) -> aiodns.DNSResolver:
    servers = list(PUBLIC_DNS_SERVERS)
    random.shuffle(servers)
    return aiodns.DNSResolver(
        nameservers=servers,
        timeout=timeout,
        tries=2,
    )


async def resolve_with_retry(
    resolver: aiodns.DNSResolver,
    host: str,
    qtype: str = "A",
    max_retries: int = DNS_MAX_RETRIES,
    backoff_base: float = DNS_BACKOFF_BASE,
):
    for attempt in range(max_retries):
        try:
            return await resolver.query(host, qtype)
        except aiodns.error.DNSError as exc:
            error_code = exc.args[0] if exc.args else 0
            if error_code in (1, 4):
                return None
        except asyncio.CancelledError:
            return None
        except Exception:
            pass
        if attempt < max_retries - 1:
            wait = backoff_base * (2 ** attempt) + random.uniform(0, 0.3)
            await asyncio.sleep(wait)
    return None


class RateLimiter:
    """Token-bucket rate limiter for DNS queries per second."""

    def __init__(self, queries_per_second: float = 100.0):
        self._interval = 1.0 / queries_per_second
        self._sem = asyncio.Semaphore(DNS_CONCURRENCY)
        self._last = 0.0

    async def acquire(self):
        await self._sem.acquire()
        loop = asyncio.get_event_loop()
        now = loop.time()
        wait = self._last + self._interval - now
        if wait > 0:
            await asyncio.sleep(wait)
        self._last = loop.time()

    def release(self):
        self._sem.release()


@dataclass(frozen=True)
class WildcardDnsProfile:
    """Wildcard DNS detection result — IP set only, no HTTP baselines."""
    wildcard_ips: FrozenSet[str]


def is_wildcard_hit(resolved_ips: Set[str], wildcard_ips: FrozenSet[str]) -> bool:
    """Return True if any resolved IP belongs to the wildcard union set.

    Used during the wordlist resolution phase (Stage 2) to discard false
    positives: ``ips.intersection(wildcard_ips) != empty`` → wildcard.
    """
    if not wildcard_ips or not resolved_ips:
        return False
    return bool(resolved_ips.intersection(wildcard_ips))


async def detect_wildcard_ips(
    domain: str,
    probe_count: int = WILDCARD_PROBE_COUNT_MAX,
) -> WildcardDnsProfile:
    """Build the wildcard IP union set by resolving multiple random subdomains.

    Generates ``probe_count`` high-entropy labels (default 10) to defeat
    Round-Robin DNS rotations used by Cloudflare et al.  Every IP seen
    across all probes is added to a single ``set()`` — the mathematical
    union of the wildcard signature.
    """
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return WildcardDnsProfile(frozenset())

    probe_count = max(WILDCARD_PROBE_COUNT_MIN, min(probe_count, WILDCARD_PROBE_COUNT_MAX))
    resolver = create_aiodns_resolver()
    wildcard_ips: Set[str] = set()

    async def _probe_one() -> Set[str]:
        label = _generate_high_entropy_label()
        probe_host = f"{label}.{domain}"
        result = await resolve_with_retry(
            resolver, probe_host, "A", max_retries=1, backoff_base=0.2,
        )
        if result:
            return {r.host for r in result}
        return set()

    # Resolve all probes concurrently and union the results.
    probe_results = await asyncio.gather(
        *(_probe_one() for _ in range(probe_count)),
        return_exceptions=True,
    )
    for result in probe_results:
        if isinstance(result, set):
            wildcard_ips.update(result)

    return WildcardDnsProfile(wildcard_ips=frozenset(wildcard_ips))
