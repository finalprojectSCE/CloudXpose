"""Stage 2 — Origin IP Discovery via Favicon Hashing.

WHY MMH3 HASHING:
    Shodan indexes the MurmurHash3 (32-bit) of every favicon it encounters
    during its internet-wide scans.  By fetching a target's /favicon.ico,
    computing the same hash locally, and querying Shodan with the filter
    ``http.favicon.hash:<hash>``, we can discover backend servers that
    serve the same favicon but are NOT behind Cloudflare or any other
    CDN/WAF proxy.  These are "Candidate Origin IPs" — direct routes to
    the real infrastructure that bypass edge protections entirely.

The workflow:
    1. GET https://<target>/favicon.ico  (follow redirects, skip cert errors)
    2. Base64-encode the raw bytes  (Shodan uses the b64 of the body)
    3. Compute mmh3.hash(base64_bytes) → signed 32-bit int
    4. POST to Shodan: /shodan/host/search?query=http.favicon.hash:<hash>
    5. Extract unique IPv4 addresses from the response facets
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import logging
import re
from dataclasses import dataclass, field
from typing import List, Optional

import httpx
import mmh3

from ..config import settings

logger = logging.getLogger("favicon_hasher")

FAVICON_TIMEOUT = 10.0
SHODAN_API_BASE = "https://api.shodan.io"
SHODAN_TIMEOUT = 20.0
SHODAN_MAX_RETRIES = 3
SHODAN_BACKOFF_BASE = 2.0
FAVICON_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
}


@dataclass
class FaviconOriginResult:
    """Encapsulates the Stage 1.5 output."""
    favicon_hash: Optional[int] = None
    favicon_url: Optional[str] = None
    candidate_origin_ips: List[str] = field(default_factory=list)
    shodan_total_results: int = 0
    error: Optional[str] = None


def _compute_favicon_mmh3(raw_bytes: bytes) -> int:
    """Reproduce Shodan's favicon fingerprint.

    Shodan base64-encodes the raw HTTP body and then hashes that string
    with MurmurHash3 (32-bit, seed 0).  The result is a signed int.
    """
    b64_encoded = base64.encodebytes(raw_bytes)
    return mmh3.hash(b64_encoded)


def _is_public_ipv4(ip_str: str) -> bool:
    """Return True for routable, non-reserved IPv4 addresses."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.version == 4 and addr.is_global
    except ValueError:
        return False


async def _fetch_favicon(domain: str) -> Optional[bytes]:
    """Download /favicon.ico from the target, tolerating TLS errors."""
    urls_to_try = [
        f"https://{domain}/favicon.ico",
        f"http://{domain}/favicon.ico",
    ]
    if not domain.startswith("www."):
        urls_to_try.append(f"https://www.{domain}/favicon.ico")
    async with httpx.AsyncClient(
        follow_redirects=True, verify=False, timeout=FAVICON_TIMEOUT, headers=FAVICON_HEADERS,
    ) as client:
        for url in urls_to_try:
            try:
                resp = await client.get(url, follow_redirects=True)
                if resp.status_code == 200 and len(resp.content) > 0:
                    logger.info("Fetched favicon from %s (%d bytes)", url, len(resp.content))
                    return resp.content
            except (httpx.TimeoutException, httpx.HTTPError, OSError):
                continue
            except Exception:
                continue
    return None


async def _query_shodan_favicon(
    favicon_hash: int,
    api_key: str,
) -> List[str]:
    """Search Shodan for hosts serving a favicon with the given MMH3 hash.

    Implements exponential backoff for rate-limit (429) and server errors.
    Returns de-duplicated public IPv4 addresses.
    """
    query = f"http.favicon.hash:{favicon_hash}"
    url = f"{SHODAN_API_BASE}/shodan/host/search"
    params = {"key": api_key, "query": query, "minify": "true"}

    async with httpx.AsyncClient(
        follow_redirects=True, verify=False, timeout=SHODAN_TIMEOUT,
    ) as client:
        for attempt in range(1, SHODAN_MAX_RETRIES + 1):
            try:
                resp = await client.get(url, params=params)

                if resp.status_code == 429 or 500 <= resp.status_code < 600:
                    wait = min(60.0, SHODAN_BACKOFF_BASE ** attempt)
                    logger.warning(
                        "Shodan status=%s attempt=%s backoff=%.1fs",
                        resp.status_code, attempt, wait,
                    )
                    if attempt < SHODAN_MAX_RETRIES:
                        await asyncio.sleep(wait)
                        continue
                    return []

                if resp.status_code == 401:
                    logger.error("Shodan API: invalid key (401)")
                    return []

                if resp.status_code != 200:
                    logger.warning("Shodan unexpected status=%s", resp.status_code)
                    return []

                data = resp.json()
                matches = data.get("matches", [])
                ips: set[str] = set()
                for match in matches:
                    ip = match.get("ip_str", "")
                    if _is_public_ipv4(ip):
                        ips.add(ip)
                logger.info(
                    "Shodan returned %d matches, %d unique public IPs for hash %d",
                    len(matches), len(ips), favicon_hash,
                )
                return sorted(ips)

            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                wait = min(60.0, SHODAN_BACKOFF_BASE ** attempt)
                logger.warning(
                    "Shodan request error attempt=%s backoff=%.1fs error=%s",
                    attempt, wait, exc,
                )
                if attempt < SHODAN_MAX_RETRIES:
                    await asyncio.sleep(wait)
                    continue
                return []
            except Exception as exc:
                logger.error("Shodan unexpected error: %s", exc)
                return []

    return []


async def discover_origin_ips_via_favicon(
    domain: str,
    *,
    shodan_api_key: Optional[str] = None,
) -> FaviconOriginResult:
    """End-to-end Stage 1.5: favicon fetch → MMH3 → Shodan → origin IPs."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return FaviconOriginResult(error="Empty domain")

    key = shodan_api_key or settings.shodan_api_key
    if not key:
        return FaviconOriginResult(
            error="Shodan API key not configured — skipping favicon origin discovery",
        )

    raw = await _fetch_favicon(domain)
    if raw is None:
        return FaviconOriginResult(error=f"Could not fetch favicon from {domain}")

    fav_hash = _compute_favicon_mmh3(raw)
    logger.info("Favicon MMH3 hash for %s: %d", domain, fav_hash)

    ips = await _query_shodan_favicon(fav_hash, key)

    return FaviconOriginResult(
        favicon_hash=fav_hash,
        favicon_url=f"https://{domain}/favicon.ico",
        candidate_origin_ips=ips,
        shodan_total_results=len(ips),
    )
