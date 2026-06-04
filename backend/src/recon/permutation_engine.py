"""
Permutation and Alterations Engine for subdomain attack surface expansion.

Takes validated subdomains from Stages 1+2 and generates permutations using
common cloud/dev keywords and separators, then resolves them via DNS only.
"""
from __future__ import annotations

import asyncio
from typing import Iterable, List, Optional, Set

from .dns_config import (
    DNS_CONCURRENCY,
    RateLimiter,
    create_aiodns_resolver,
    resolve_with_retry,
)

PERMUTATION_KEYWORDS = [
    "dev", "test", "staging", "api", "backup", "v1", "v2",
    "s3", "cloud", "old", "new", "prod", "uat", "qa",
    "internal", "admin", "cdn", "static", "media", "data",
    "logs", "files", "assets", "storage", "db", "cache",
]

SEPARATORS = ["-", "."]


def _unique(seq: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in seq:
        x = (item or "").strip().lower().rstrip(".")
        if x and x not in seen:
            seen.add(x)
            out.append(x)
    return out


def generate_permutations(
    subdomains: List[str],
    target_domain: str,
    max_total: int = 2000,
) -> List[str]:
    """Generate permutations by prepending/appending keywords with separators."""
    target = target_domain.strip().lower().rstrip(".")
    if not target:
        return []

    existing: Set[str] = set()
    for s in subdomains:
        existing.add(s.strip().lower().rstrip("."))

    permutations: List[str] = []
    seen: Set[str] = set(existing)

    for sub in subdomains:
        sub_clean = sub.strip().lower().rstrip(".")
        if not sub_clean.endswith("." + target):
            continue
        prefix_part = sub_clean[: -(len(target) + 1)]
        if not prefix_part:
            continue

        for kw in PERMUTATION_KEYWORDS:
            for sep in SEPARATORS:
                candidates = [
                    f"{prefix_part}{sep}{kw}.{target}",
                    f"{kw}{sep}{prefix_part}.{target}",
                ]
                for c in candidates:
                    if c not in seen:
                        seen.add(c)
                        permutations.append(c)
                        if len(permutations) >= max_total:
                            return permutations

    return permutations


async def resolve_permutations(
    permutations: List[str],
    concurrency: int = DNS_CONCURRENCY,
    queries_per_second: float = 80.0,
) -> List[str]:
    """Resolve permuted hostnames via DNS only. Accept any host with a valid A record."""
    if not permutations:
        return []

    resolver = create_aiodns_resolver()
    limiter = RateLimiter(queries_per_second=queries_per_second)

    async def check_one(host: str) -> Optional[str]:
        await limiter.acquire()
        try:
            result = await resolve_with_retry(resolver, host, "A", max_retries=2)
            if result and len(result) > 0:
                return host
            return None
        finally:
            limiter.release()

    tasks = [check_one(h) for h in permutations]
    results = await asyncio.gather(*tasks, return_exceptions=True)

    live: List[str] = []
    for r in results:
        if isinstance(r, str):
            live.append(r)
    return live
