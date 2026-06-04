"""ProjectDiscovery Chaos API client for passive subdomain enumeration.

Chaos returns subdomains that are often pre-filtered for wildcard entries,
making them higher-signal than raw Certificate Transparency feeds. This
module handles authentication, exponential backoff on rate limits, and
normalization of results into the shared subdomain list format.
"""
from __future__ import annotations

import asyncio
import logging
from typing import List, Optional

import httpx

from ..config import settings

logger = logging.getLogger("chaos_client")

CHAOS_API_BASE = "https://dns.projectdiscovery.io/dns"
CHAOS_REQUEST_TIMEOUT = 15.0
CHAOS_MAX_RETRIES = 4
CHAOS_BACKOFF_BASE = 1.5


async def query_chaos_subdomains(
    domain: str,
    *,
    api_key: Optional[str] = None,
    timeout_seconds: float = CHAOS_REQUEST_TIMEOUT,
    max_retries: int = CHAOS_MAX_RETRIES,
) -> List[str]:
    """Fetch subdomains for *domain* from the Chaos API.

    Returns an empty list when the API key is missing or the request fails
    after exhausting retries (graceful degradation).
    """
    key = api_key or settings.chaos_api_key
    if not key:
        logger.info("Chaos API key not configured — skipping Chaos source")
        return []

    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return []

    url = f"{CHAOS_API_BASE}/{domain}/subdomains"
    headers = {
        "Authorization": key,
        "Accept": "application/json",
    }

    async with httpx.AsyncClient(
        follow_redirects=True, verify=False, timeout=timeout_seconds,
    ) as client:
        for attempt in range(1, max_retries + 1):
            try:
                resp = await client.get(url, headers=headers)

                if resp.status_code == 429 or 500 <= resp.status_code < 600:
                    wait = min(30.0, CHAOS_BACKOFF_BASE ** attempt)
                    logger.warning(
                        "Chaos API status=%s attempt=%s backoff=%.1fs",
                        resp.status_code, attempt, wait,
                    )
                    if attempt < max_retries:
                        await asyncio.sleep(wait)
                        continue
                    return []

                if resp.status_code == 401:
                    logger.error("Chaos API: invalid API key (401)")
                    return []

                if resp.status_code != 200:
                    logger.warning("Chaos API unexpected status=%s", resp.status_code)
                    return []

                data = resp.json()
                raw_subs: List[str] = data.get("subdomains", [])
                # Chaos returns bare labels; append the root domain.
                normalized: List[str] = []
                for label in raw_subs:
                    label = (label or "").strip().lower()
                    if not label:
                        continue
                    fqdn = f"{label}.{domain}" if not label.endswith(domain) else label
                    normalized.append(fqdn)
                logger.info(
                    "Chaos API returned %d subdomains for %s", len(normalized), domain,
                )
                return sorted(set(normalized))

            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                wait = min(30.0, CHAOS_BACKOFF_BASE ** attempt)
                logger.warning(
                    "Chaos API request error attempt=%s backoff=%.1fs error=%s",
                    attempt, wait, exc,
                )
                if attempt < max_retries:
                    await asyncio.sleep(wait)
                    continue
                return []
            except Exception as exc:
                logger.error("Chaos API unexpected error: %s", exc)
                return []

    return []
