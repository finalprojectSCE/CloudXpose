"""JS scraping utilities for finding hidden random-string S3 URLs from live subdomains.

Uses aiohttp with strict timeouts and bounded concurrency.  Hosts resolving
exclusively to known wildcard IPs are skipped entirely (no HTTP to Cloudflare).
"""
from __future__ import annotations

import asyncio
import logging
import re
import ssl
from html.parser import HTMLParser
from typing import FrozenSet, List, Optional, Set
from urllib.parse import urljoin, urlparse

import aiohttp

from .dns_config import create_aiodns_resolver, is_wildcard_hit, resolve_with_retry

S3_URL_RE = re.compile(
    r"(?:https?:\/\/)?(?:[a-zA-Z0-9.-]+\.)?s3(?:-[a-z0-9-]+)?\.amazonaws\.com\/[a-zA-Z0-9._-]+",
    re.IGNORECASE,
)

HTTP_TIMEOUT_TOTAL = 10.0
HTTP_TIMEOUT_CONNECT = 5.0
SCRAPE_CONCURRENCY = 60
MAX_RESOURCES_PER_HOST = 80
MAX_RESPONSE_BYTES = 2_000_000
RESOURCE_EXTENSIONS = (".js", ".map", ".json", ".xml", ".txt", ".config", ".yaml", ".yml")

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode = ssl.CERT_NONE

_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
}

logger = logging.getLogger("recon_pipeline")


def _looks_like_target_resource(url: str) -> bool:
    u = (url or "").strip().lower()
    if not u:
        return False
    if u.startswith("data:") or u.endswith(
        (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".woff", ".woff2")
    ):
        return False
    p = urlparse(u)
    path = p.path or u
    return any(path.endswith(ext) for ext in RESOURCE_EXTENSIONS)


class _ScriptSrcParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.resource_refs: List[str] = []

    def handle_starttag(self, tag: str, attrs):  # type: ignore[override]
        tag_name = tag.lower()
        for key, value in attrs:
            key_l = key.lower()
            if key_l in ("src", "href") and value:
                v = str(value).strip()
                if not v:
                    continue
                if tag_name == "script":
                    self.resource_refs.append(v)
                elif _looks_like_target_resource(v):
                    self.resource_refs.append(v)


def _normalize_resource_url(ref: str, base_url: str) -> Optional[str]:
    r = (ref or "").strip()
    if not r:
        return None
    if r.startswith("//"):
        parsed = urlparse(base_url)
        return f"{parsed.scheme}:{r}"
    if r.startswith("http://") or r.startswith("https://"):
        return r
    return urljoin(base_url, r)


def _create_scrape_session() -> aiohttp.ClientSession:
    return aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=HTTP_TIMEOUT_TOTAL, connect=HTTP_TIMEOUT_CONNECT),
        connector=aiohttp.TCPConnector(
            limit=SCRAPE_CONCURRENCY,
            limit_per_host=4,
            ttl_dns_cache=120,
            ssl=_SSL_CTX,
            enable_cleanup_closed=True,
        ),
        headers=_HEADERS,
    )


async def _aio_fetch_text(session: aiohttp.ClientSession, url: str) -> str:
    timeout = aiohttp.ClientTimeout(total=HTTP_TIMEOUT_TOTAL, connect=HTTP_TIMEOUT_CONNECT)
    try:
        async with session.get(
            url,
            ssl=False,
            allow_redirects=True,
            timeout=timeout,
            headers=_HEADERS,
        ) as resp:
            if resp.status >= 400:
                return ""
            content = await resp.content.read(MAX_RESPONSE_BYTES)
            return content.decode(resp.charset or "utf-8", errors="ignore")
    except asyncio.TimeoutError:
        logger.debug("Stage 4 fetch timeout: %s", url)
        return ""
    except aiohttp.ClientError as exc:
        logger.debug("Stage 4 client error for %s: %s", url, exc)
        return ""
    except Exception as exc:
        logger.debug("Stage 4 unexpected fetch error for %s: %s", url, exc)
        return ""


async def _host_resolves_to_wildcard(host: str, wildcard_ips: FrozenSet[str]) -> bool:
    """Intersection-based wildcard check (Union Algorithm).

    Resolves the host and checks ``ips.intersection(wildcard_ips)``.
    If the intersection is non-empty, the host is considered a false
    positive produced by wildcard/Round-Robin DNS and is discarded.
    A host with no A records at all is also treated as dead/wildcard.
    """
    if not wildcard_ips:
        return False
    resolver = create_aiodns_resolver(timeout=2.0)
    result = await resolve_with_retry(resolver, host, "A", max_retries=1, backoff_base=0.2)
    if not result:
        return True
    resolved = {r.host for r in result}
    return is_wildcard_hit(resolved, wildcard_ips)


async def discover_live_subdomains(
    subdomains: List[str],
    wildcard_ips: FrozenSet[str] = frozenset(),
) -> List[str]:
    """Return subdomains reachable via HTTP(S), skipping wildcard-IP hosts.

    Uses aiohttp with strict timeouts and bounded concurrency.
    """
    if not subdomains:
        return []

    sem = asyncio.Semaphore(SCRAPE_CONCURRENCY)

    async def check(session: aiohttp.ClientSession, host: str) -> Optional[str]:
        async with sem:
            if wildcard_ips and await _host_resolves_to_wildcard(host, wildcard_ips):
                return None
            for scheme in ("https", "http"):
                try:
                    async with session.get(
                        f"{scheme}://{host}", ssl=_SSL_CTX, allow_redirects=True,
                    ) as resp:
                        if resp.status < 500:
                            return host
                except (asyncio.TimeoutError, aiohttp.ClientError, OSError):
                    continue
                except Exception:
                    continue
            return None

    async with _create_scrape_session() as session:
        tasks = [check(session, s.strip()) for s in subdomains if s.strip()]
        results = await asyncio.gather(*tasks, return_exceptions=True)

    return [r for r in results if isinstance(r, str)]


async def scrape_s3_hosts_from_live_subdomains(live_subdomains: List[str]) -> List[str]:
    urls = await scrape_s3_urls_from_live_subdomains(live_subdomains)
    hosts: Set[str] = set()
    for u in urls:
        with_scheme = u if u.startswith("http://") or u.startswith("https://") else f"https://{u}"
        try:
            host = (urlparse(with_scheme).hostname or "").lower()
            if host:
                hosts.add(host)
        except Exception:
            continue
    return sorted(hosts)


async def scrape_s3_urls_from_live_subdomains(live_subdomains: List[str]) -> List[str]:
    """Fetch HTML + JS resources from live hosts and extract S3 URLs."""
    if not live_subdomains:
        return []

    found: Set[str] = set()
    sem = asyncio.Semaphore(SCRAPE_CONCURRENCY)

    async def scrape_one(session: aiohttp.ClientSession, sub: str) -> None:
        async with sem:
            base_url = f"https://{sub}"
            html = await _aio_fetch_text(session, base_url)
            if not html:
                base_url = f"http://{sub}"
                html = await _aio_fetch_text(session, base_url)
            if not html:
                return

            parser = _ScriptSrcParser()
            try:
                parser.feed(html)
            except Exception:
                return
            resource_refs = parser.resource_refs

            regex_refs = re.findall(
                r"""["']([^"']+\.(?:js|map|json|xml|txt|config|yaml|yml)(?:\?[^"']*)?)["']""",
                html,
                flags=re.IGNORECASE,
            )
            resource_refs.extend(regex_refs)

            resource_urls: List[str] = []
            seen_urls: Set[str] = set()
            for ref in resource_refs:
                normalized = _normalize_resource_url(ref, base_url)
                if not normalized or normalized in seen_urls:
                    continue
                seen_urls.add(normalized)
                if not _looks_like_target_resource(normalized):
                    continue
                resource_urls.append(normalized)
                if len(resource_urls) >= MAX_RESOURCES_PER_HOST:
                    break

            for resource_url in resource_urls:
                body_text = await _aio_fetch_text(session, resource_url)
                if not body_text:
                    continue
                for match in S3_URL_RE.findall(body_text):
                    norm = match.strip().strip("\"'()[]{}")
                    if not norm.startswith("http://") and not norm.startswith("https://"):
                        norm = "https://" + norm
                    found.add(norm.lower())

    async with _create_scrape_session() as session:
        tasks = [scrape_one(session, s) for s in live_subdomains]
        await asyncio.gather(*tasks, return_exceptions=True)

    return sorted(found)


def extract_bucket_candidates_from_s3_urls(
    s3_urls: List[str],
    target_keyword: str,
    aliases: Optional[List[str]] = None,
) -> List[str]:
    buckets: Set[str] = set()
    anchor_set = {x.lower() for x in (aliases or []) if x}
    if target_keyword:
        anchor_set.add(target_keyword.lower())

    for raw in s3_urls:
        if not raw:
            continue
        url = raw if raw.startswith("http://") or raw.startswith("https://") else f"https://{raw}"
        try:
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            path_parts = [p for p in (parsed.path or "").split("/") if p]

            if ".s3." in host and not host.startswith("s3."):
                bucket = host.split(".s3.", 1)[0]
                if bucket:
                    buckets.add(bucket)
                    continue

            if host.startswith("s3.") or host.startswith("s3-"):
                if path_parts:
                    buckets.add(path_parts[0].lower())
        except Exception:
            continue

    if not anchor_set:
        return sorted(buckets)
    return sorted(b for b in buckets if any(anchor in b for anchor in anchor_set))
