"""
Stage 6: S3 bucket exposure probing (aiohttp, strict timeouts, high concurrency).

Uses aiohttp with hard connect + total timeouts so dead/slow endpoints never
block the pipeline.  DNS pre-filtering via aiodns keeps the HTTP phase lean.

SNI SPOOFING (Origin IP bypass):
    When probing Candidate Origin IPs discovered via favicon hashing
    (Stage 1.5), we connect directly to the raw IP address but inject
    the target's domain into the HTTP ``Host`` header.  This decouples
    the network routing destination from the logical Host, letting us
    reach backend infrastructure without triggering Cloudflare's WAF
    rules or encountering SSL/TLS Virtual Hosting errors.

    The ``ssl.SSLContext`` is configured with ``check_hostname=False``
    and ``verify_mode=CERT_NONE`` because the server's certificate is
    issued for the domain name, not the IP — strict verification would
    always fail and block the probe.
"""
from __future__ import annotations

import asyncio
import gzip
import logging
import socket
import ssl
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import List, Optional, Tuple
from urllib.parse import quote

import aiohttp
from aiohttp.resolver import AsyncResolver

from src.recon.dns_config import create_aiodns_resolver, resolve_with_retry

logger = logging.getLogger("bucket_prober")

# ---------------------------------------------------------------------------
# Tunables — Stage 5 S3 probing
# ---------------------------------------------------------------------------
PROBE_TIMEOUT_TOTAL = 10.0
PROBE_TIMEOUT_SOCK_CONNECT = 5.0
PROBE_TIMEOUT_SOCK_READ = 5.0
DNS_PREFILTER_TIMEOUT = 1.0
STAGE5_PROBE_CONCURRENCY = 100
STAGE5_HTTP_CONCURRENCY = 50

BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".svg",
    ".pdf", ".zip", ".tar", ".rar", ".7z",
    ".exe", ".dll", ".so", ".dylib", ".bin",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".mp4", ".mp3", ".wav", ".avi", ".mov", ".webm", ".ogg", ".flac",
    ".pyc", ".class", ".o", ".obj",
}
PRIORITY_EXTENSIONS = (
    ".env", ".json", ".csv", ".txt", ".sql", ".pem", ".key",
    ".cfg", ".conf", ".yml", ".yaml", ".xml", ".log", ".md", ".html", ".htm",
    ".bak",
)
SAMPLE_EXTENSIONS = set(PRIORITY_EXTENSIONS)
COMMON_OBJECT_KEYS = [
    ".env", "sample_dummy_env_for_dlp_test.env", "sample.env", "env.txt",
    "config.json", "config.yml", "config.yaml", "config.txt",
    "secrets.json", "credentials.json", "settings.json",
    "test.txt", "readme.txt", "README.md", "file.txt", "data.json",
    "sample.txt", "sample.json", "secret.txt", "public.txt", "info.txt",
    "index.html",
]
MAX_FILES_PER_BUCKET = 5
MAX_FILE_BYTES = 1 * 1024 * 1024
LIST_MAX_KEYS = 100

S3_REQUEST_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 OSINT-Tool/1.0"
    ),
    "Accept": "*/*",
    "Accept-Language": "en-US,en;q=0.9",
}

# Standard SSL context for S3 probing — AWS issues valid certs for
# *.s3.amazonaws.com so a full verification handshake succeeds and is
# required for reliable connectivity.
_S3_SSL_CTX_STRICT = ssl.create_default_context()

# Permissive SSL context for "dot buckets" (e.g. flaws.cloud).
# AWS's wildcard cert *.s3.amazonaws.com only covers a single subdomain
# level.  A bucket named "flaws.cloud" produces the hostname
# flaws.cloud.s3.amazonaws.com — two levels deep — so the strict
# context raises SSLCertVerificationError and aiohttp drops the
# connection as a timeout.  Disabling hostname checking for these
# specific requests is the only way to reach them.
_S3_SSL_CTX_PERMISSIVE = ssl.create_default_context()
_S3_SSL_CTX_PERMISSIVE.check_hostname = False
_S3_SSL_CTX_PERMISSIVE.verify_mode = ssl.CERT_NONE


def _ssl_ctx_for_bucket(bucket_name: str) -> ssl.SSLContext:
    """Pick strict or permissive TLS depending on whether the name has dots."""
    if "." in bucket_name:
        return _S3_SSL_CTX_PERMISSIVE
    return _S3_SSL_CTX_STRICT


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class SampledFile:
    key: str
    size: int
    content_preview: str
    content_full: Optional[str] = None


@dataclass
class BucketProbeResult:
    name: str
    base_url: str
    exposed: bool
    http_status: int
    list_error: Optional[str] = None
    aws_region: Optional[str] = None
    object_keys: List[str] = field(default_factory=list)
    sampled_files: List[SampledFile] = field(default_factory=list)


# ---------------------------------------------------------------------------
# DNS pre-filter
# ---------------------------------------------------------------------------
async def is_s3_bucket_hostname_resolvable(
    bucket_name: str,
    timeout_s: float = DNS_PREFILTER_TIMEOUT,
) -> bool:
    host = f"{bucket_name}.s3.amazonaws.com"
    resolver = create_aiodns_resolver(timeout=timeout_s)
    result = await resolve_with_retry(resolver, host, "A", max_retries=1, backoff_base=0.2)
    return result is not None and len(result) > 0


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _s3_list_url(bucket_name: str) -> str:
    return f"https://{bucket_name}.s3.amazonaws.com/?list-type=2&max-keys={LIST_MAX_KEYS}"


def _s3_object_url(bucket_name: str, key: str, path_style: bool = False) -> str:
    quoted_key = quote(key, safe="/")
    if path_style:
        return f"https://s3.amazonaws.com/{bucket_name}/{quoted_key}"
    return f"https://{bucket_name}.s3.amazonaws.com/{quoted_key}"


def _is_binary_extension(key: str) -> bool:
    kl = key.lower()
    return any(kl.endswith(ext) or kl.endswith(ext + ".gz") for ext in BINARY_EXTENSIONS)


def _has_readable_extension(key: str) -> bool:
    if _is_binary_extension(key):
        return False
    kl = key.lower()
    # Strip a single .gz wrapper so e.g. backup.sql.gz is treated like backup.sql.
    # Decompression itself happens at fetch time in _fetch_one_key.
    if kl.endswith(".gz"):
        kl = kl[:-3]
    return any(kl.endswith(ext) or f".{kl}".endswith(ext) for ext in SAMPLE_EXTENSIONS)


def _priority_rank(key: str) -> int:
    kl = key.lower()
    if kl.endswith(".gz"):
        kl = kl[:-3]
    for i, ext in enumerate(PRIORITY_EXTENSIONS):
        if kl.endswith(ext) or f".{kl}".endswith(ext):
            return i
    return len(PRIORITY_EXTENSIONS)


S3_NS = "http://s3.amazonaws.com/doc/2006-03-01/"


def _parse_s3_list_response(body: str) -> List[Tuple[str, int]]:
    result: List[Tuple[str, int]] = []
    try:
        root = ET.fromstring(body)
        for tag_prefix in (f"{{{S3_NS}}}", ""):
            nodes = root.findall(f".//{tag_prefix}Contents")
            if not nodes:
                continue
            for node in nodes:
                key_el = node.find(f"{tag_prefix}Key")
                size_el = node.find(f"{tag_prefix}Size")
                if key_el is not None and key_el.text:
                    sz = 0
                    if size_el is not None and size_el.text:
                        try:
                            sz = int(size_el.text)
                        except (TypeError, ValueError):
                            pass
                    result.append((key_el.text, sz))
            break
    except ET.ParseError:
        pass
    return result


def _decode_text_strict(content: bytes) -> Tuple[str, bool]:
    try:
        return (content.decode("utf-8"), True)
    except UnicodeDecodeError:
        pass
    try:
        decoded = content.decode("utf-8", errors="replace")
        if decoded.count("\uFFFD") > min(50, len(decoded) // 10):
            return ("", False)
        return (decoded, True)
    except Exception:
        return ("", False)


# ---------------------------------------------------------------------------
# Per-object fetch (aiohttp)
# ---------------------------------------------------------------------------
async def _fetch_one_key(
    session: aiohttp.ClientSession,
    bucket_name: str,
    key: str,
    http_sem: asyncio.Semaphore,
    ssl_ctx: ssl.SSLContext,
) -> Optional[Tuple[bytes, str, Optional[str]]]:
    for path_style in (False, True):
        url = _s3_object_url(bucket_name, key, path_style=path_style)
        try:
            async with http_sem:
                async with session.get(url, ssl=ssl_ctx) as resp:
                    if resp.status != 200:
                        continue
                    raw = await resp.read()
                    if len(raw) > MAX_FILE_BYTES:
                        raw = raw[:MAX_FILE_BYTES]
                    decode_input = raw
                    if key.lower().endswith(".gz"):
                        try:
                            decode_input = gzip.decompress(raw)
                        except (OSError, EOFError):
                            # Mislabeled / partial gzip — fall back to raw bytes
                            # so plain text mistakenly tagged .gz still samples.
                            decode_input = raw
                        if len(decode_input) > MAX_FILE_BYTES:
                            decode_input = decode_input[:MAX_FILE_BYTES]
                    text, ok = _decode_text_strict(decode_input)
                    if not ok:
                        continue
                    return (raw, text, resp.headers.get("x-amz-bucket-region"))
        except (asyncio.TimeoutError, aiohttp.ClientError, OSError):
            continue
        except Exception:
            continue
    return None


# ---------------------------------------------------------------------------
# Direct object reads (fallback when listing is denied)
# ---------------------------------------------------------------------------
async def _try_direct_object_reads(
    session: aiohttp.ClientSession,
    bucket_name: str,
    http_sem: asyncio.Semaphore,
    ssl_ctx: ssl.SSLContext,
) -> Tuple[bool, List[SampledFile], int, Optional[str]]:
    sampled: List[SampledFile] = []
    best_status = 403
    region: Optional[str] = None
    for key in COMMON_OBJECT_KEYS:
        result = await _fetch_one_key(session, bucket_name, key, http_sem, ssl_ctx)
        if result is None:
            continue
        raw, text, rgn = result
        best_status = 200
        if rgn and not region:
            region = rgn
        preview = text[:500] + "..." if len(text) > 500 else text
        sampled.append(SampledFile(key=key, size=len(raw), content_preview=preview, content_full=text))
        if len(sampled) >= MAX_FILES_PER_BUCKET:
            break
    return (len(sampled) > 0, sampled, best_status, region)


# ---------------------------------------------------------------------------
# DNS-error classification
# ---------------------------------------------------------------------------
def _is_dns_resolution_error(exc: BaseException) -> bool:
    """Return True if *exc* is a DNS/name-resolution failure.

    ``aiohttp.ClientConnectorError`` wraps an ``os_error``; when that
    inner error is ``socket.gaierror`` (getaddrinfo failure) the bucket
    hostname simply doesn't exist.  Treating this as a clean 404 avoids
    polluting results with "connection error" noise for invalid names.
    """
    if isinstance(exc, aiohttp.ClientConnectorError):
        inner = exc.os_error
        if isinstance(inner, socket.gaierror):
            return True
        inner_str = str(inner).lower() if inner else ""
        if any(kw in inner_str for kw in ("getaddrinfo", "name or service not known",
                                           "nodename nor servname", "no such host",
                                           "dns", "nxdomain")):
            return True
    return False


# ---------------------------------------------------------------------------
# Single-bucket probe (aiohttp)
# ---------------------------------------------------------------------------
async def _head_or_ranged_get(
    session: aiohttp.ClientSession,
    url: str,
    http_sem: asyncio.Semaphore,
    ssl_ctx: ssl.SSLContext,
) -> Tuple[int, Optional[str], str]:
    """Try HEAD first; on failure fall back to a Range-limited GET.

    Some bucket policies block HEAD but allow GET.  The ``Range`` header
    caps the download to 2 bytes so we never pull a large body just to
    check reachability.  Returns ``(status, region, method_used)``.

    DNS resolution errors (NXDOMAIN) are distinguished from network
    timeouts: they return ``(404, None, "DNS_NXDOMAIN")`` so the caller
    can treat them as a clean "bucket does not exist" instead of an error.
    """
    # --- Attempt 1: HEAD ---
    try:
        async with http_sem:
            async with session.head(url, ssl=ssl_ctx, allow_redirects=True) as resp:
                return (resp.status, resp.headers.get("x-amz-bucket-region"), "HEAD")
    except aiohttp.ClientConnectorError as exc:
        if _is_dns_resolution_error(exc):
            return (404, None, "DNS_NXDOMAIN")
    except (asyncio.TimeoutError, aiohttp.ClientError, OSError):
        pass
    except Exception:
        pass

    # --- Attempt 2: GET with Range header (minimal download) ---
    try:
        range_headers = {"Range": "bytes=0-1"}
        async with http_sem:
            async with session.get(
                url, ssl=ssl_ctx, allow_redirects=True, headers=range_headers,
            ) as resp:
                await resp.read()
                status = resp.status
                if status == 206:
                    status = 200
                return (status, resp.headers.get("x-amz-bucket-region"), "GET-range")
    except aiohttp.ClientConnectorError as exc:
        if _is_dns_resolution_error(exc):
            return (404, None, "DNS_NXDOMAIN")
    except (asyncio.TimeoutError, aiohttp.ClientError, OSError):
        pass
    except Exception:
        pass

    return (0, None, "FAILED")


async def _probe_one_bucket(
    session: aiohttp.ClientSession,
    bucket_name: str,
    http_sem: asyncio.Semaphore,
) -> BucketProbeResult:
    base_url = f"https://{bucket_name}.s3.amazonaws.com"
    list_url = _s3_list_url(bucket_name)
    ssl_ctx = _ssl_ctx_for_bucket(bucket_name)

    # Reachability check: HEAD → Range-GET fallback
    head_status, region, method = await _head_or_ranged_get(session, list_url, http_sem, ssl_ctx)

    # DNS failure → bucket hostname does not exist, discard silently as 404
    if method == "DNS_NXDOMAIN":
        return BucketProbeResult(
            name=bucket_name, base_url=base_url, exposed=False,
            http_status=404,
            list_error="DNS: bucket hostname does not exist (NXDOMAIN)",
        )

    if head_status == 0:
        return BucketProbeResult(
            name=bucket_name, base_url=base_url, exposed=False,
            http_status=0,
            list_error=f"{method}: timeout/connection error on both HEAD and GET-range",
        )

    if head_status == 200:
        try:
            async with http_sem:
                async with session.get(list_url, ssl=ssl_ctx) as list_resp:
                    body = await list_resp.text()
        except aiohttp.ClientConnectorError as exc:
            if _is_dns_resolution_error(exc):
                return BucketProbeResult(
                    name=bucket_name, base_url=base_url, exposed=False,
                    http_status=404,
                    list_error="DNS: bucket hostname does not exist (NXDOMAIN)",
                )
            return BucketProbeResult(
                name=bucket_name, base_url=base_url, exposed=True,
                http_status=head_status, aws_region=region,
                list_error=f"{method} 200 but full GET connection error",
            )
        except (asyncio.TimeoutError, aiohttp.ClientError, OSError):
            return BucketProbeResult(
                name=bucket_name, base_url=base_url, exposed=True,
                http_status=head_status, aws_region=region,
                list_error=f"{method} 200 but full GET timed out",
            )
        except Exception:
            return BucketProbeResult(
                name=bucket_name, base_url=base_url, exposed=True,
                http_status=head_status, aws_region=region,
                list_error=f"{method} 200 but full GET failed",
            )

        key_size_pairs = _parse_s3_list_response(body)
        object_keys = [k for k, _ in key_size_pairs]
        readable = [(k, sz) for k, sz in key_size_pairs if _has_readable_extension(k) and sz > 0]
        readable.sort(key=lambda x: (_priority_rank(x[0]), x[1]))
        to_sample = readable[:MAX_FILES_PER_BUCKET]

        sampled: List[SampledFile] = []
        for key, _sz in to_sample:
            result = await _fetch_one_key(session, bucket_name, key, http_sem, ssl_ctx)
            if result is None:
                continue
            raw, text, rgn = result
            if rgn and not region:
                region = rgn
            preview = text[:500] + "..." if len(text) > 500 else text
            sampled.append(SampledFile(key=key, size=len(raw), content_preview=preview, content_full=text))

        return BucketProbeResult(
            name=bucket_name, base_url=base_url, exposed=True,
            http_status=head_status, aws_region=region,
            object_keys=object_keys, sampled_files=sampled,
        )

    if head_status in (403, 404):
        exposed, sampled, best_status, direct_region = await _try_direct_object_reads(
            session, bucket_name, http_sem, ssl_ctx,
        )
        return BucketProbeResult(
            name=bucket_name, base_url=base_url, exposed=exposed,
            http_status=best_status if exposed else head_status,
            list_error=f"List denied ({head_status}); direct read: {'yes' if exposed else 'no'}",
            aws_region=region or direct_region,
            sampled_files=sampled,
        )

    return BucketProbeResult(
        name=bucket_name, base_url=base_url, exposed=False,
        http_status=head_status,
        list_error=f"HTTP {head_status}",
        aws_region=region,
    )


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------
async def probe_buckets_async(
    bucket_names: List[str],
    max_concurrent: int = STAGE5_PROBE_CONCURRENCY,
) -> List[BucketProbeResult]:
    """Probe S3 buckets: DNS pre-filter → aiohttp HEAD/GET with strict timeouts."""
    if not bucket_names:
        return []

    sem = asyncio.Semaphore(max_concurrent)
    dns_sem = asyncio.Semaphore(max_concurrent)

    async def dns_check(name: str) -> Tuple[str, bool]:
        async with dns_sem:
            ok = await is_s3_bucket_hostname_resolvable(name)
            return (name, ok)

    dns_results = await asyncio.gather(
        *(dns_check(n) for n in bucket_names), return_exceptions=True,
    )

    dead: List[BucketProbeResult] = []
    live_names: List[str] = []
    for item in dns_results:
        if isinstance(item, Exception):
            continue
        name, is_live = item
        if is_live:
            live_names.append(name)
        else:
            dead.append(BucketProbeResult(
                name=name,
                base_url=f"https://{name}.s3.amazonaws.com",
                exposed=False, http_status=0,
                list_error="DNS: not resolvable",
            ))

    if not live_names:
        return dead

    # Application-layer throttle: caps in-flight HTTP requests to prevent
    # socket/bandwidth exhaustion under high concurrency.
    http_sem = asyncio.Semaphore(STAGE5_HTTP_CONCURRENCY)

    # Bypass the host OS DNS stack entirely.  Windows with an IPv6 DNS
    # server (e.g. 2a00:a040…) causes Python's socket.getaddrinfo to
    # return false NXDOMAIN for valid AWS hostnames.  Using c-ares with
    # explicit public IPv4 nameservers resolves directly over IPv4 UDP.
    custom_resolver = AsyncResolver(nameservers=["8.8.8.8", "1.1.1.1"])

    timeout = aiohttp.ClientTimeout(
        total=PROBE_TIMEOUT_TOTAL,
        sock_connect=PROBE_TIMEOUT_SOCK_CONNECT,
        sock_read=PROBE_TIMEOUT_SOCK_READ,
    )
    connector = aiohttp.TCPConnector(
        resolver=custom_resolver,
        limit=max_concurrent,
        limit_per_host=4,
        ttl_dns_cache=120,
        ssl=_S3_SSL_CTX_STRICT,
        enable_cleanup_closed=True,
        family=socket.AF_INET,
    )

    async def bounded_probe(session: aiohttp.ClientSession, name: str) -> BucketProbeResult:
        async with sem:
            try:
                return await _probe_one_bucket(session, name, http_sem)
            except aiohttp.ClientConnectorError as exc:
                if _is_dns_resolution_error(exc):
                    return BucketProbeResult(
                        name=name,
                        base_url=f"https://{name}.s3.amazonaws.com",
                        exposed=False, http_status=404,
                        list_error="DNS: bucket hostname does not exist (NXDOMAIN)",
                    )
                return BucketProbeResult(
                    name=name,
                    base_url=f"https://{name}.s3.amazonaws.com",
                    exposed=False, http_status=0,
                    list_error="Probe connection error",
                )
            except (asyncio.TimeoutError, aiohttp.ClientError, OSError):
                return BucketProbeResult(
                    name=name,
                    base_url=f"https://{name}.s3.amazonaws.com",
                    exposed=False, http_status=0,
                    list_error="Probe timeout/error",
                )
            except Exception:
                return BucketProbeResult(
                    name=name,
                    base_url=f"https://{name}.s3.amazonaws.com",
                    exposed=False, http_status=0,
                    list_error="Probe unexpected error",
                )

    async with aiohttp.ClientSession(
        timeout=timeout,
        connector=connector,
        headers=S3_REQUEST_HEADERS,
    ) as session:
        probed = await asyncio.gather(
            *(bounded_probe(session, n) for n in live_names),
            return_exceptions=True,
        )

    results: List[BucketProbeResult] = list(dead)
    for item in probed:
        if isinstance(item, BucketProbeResult):
            results.append(item)
        elif isinstance(item, Exception):
            pass
    return results


# ---------------------------------------------------------------------------
# Origin IP probing via SNI spoofing
# ---------------------------------------------------------------------------
ORIGIN_PROBE_TIMEOUT_TOTAL = 8.0
ORIGIN_PROBE_TIMEOUT_CONNECT = 4.0
ORIGIN_PROBE_CONCURRENCY = 20


@dataclass
class OriginProbeResult:
    """Result of probing a candidate origin IP with Host-header injection."""
    ip: str
    domain: str
    reachable: bool
    http_status: int = 0
    server_header: Optional[str] = None
    title_snippet: Optional[str] = None
    error: Optional[str] = None
    is_cloudflare: bool = False


def _create_sni_ssl_context() -> ssl.SSLContext:
    """Build an SSLContext that skips hostname verification.

    Required because we connect to a raw IP but the server's TLS cert
    is issued for the domain name.  ``check_hostname=False`` +
    ``CERT_NONE`` prevents the handshake from aborting with a hostname
    mismatch error, which would otherwise block every origin probe.
    """
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


async def _probe_origin_ip(
    session: aiohttp.ClientSession,
    ip: str,
    domain: str,
    ssl_ctx: ssl.SSLContext,
) -> OriginProbeResult:
    """Hit a raw IP with the target's domain in the Host header.

    By injecting the expected ``Host`` header we instruct the remote
    server to serve the virtual-host for *domain* even though our TCP
    connection was opened to the IP directly.  This is the core SNI
    spoofing technique for bypassing CDN/WAF edge proxies.
    """
    headers = {
        **S3_REQUEST_HEADERS,
        "Host": domain,
    }
    for scheme in ("https", "http"):
        url = f"{scheme}://{ip}/"
        try:
            async with session.get(
                url, headers=headers, ssl=ssl_ctx, allow_redirects=True,
            ) as resp:
                body = await resp.text()
                server = resp.headers.get("Server", "")
                is_cf = "cloudflare" in server.lower()
                title = ""
                if "<title>" in body.lower():
                    start = body.lower().index("<title>") + 7
                    end = body.lower().index("</title>", start) if "</title>" in body.lower()[start:] else start + 80
                    title = body[start:end].strip()[:120]
                return OriginProbeResult(
                    ip=ip, domain=domain, reachable=True,
                    http_status=resp.status, server_header=server or None,
                    title_snippet=title or None, is_cloudflare=is_cf,
                )
        except (asyncio.TimeoutError, aiohttp.ClientError, OSError):
            continue
        except Exception:
            continue

    return OriginProbeResult(
        ip=ip, domain=domain, reachable=False,
        error="Connection failed on both HTTPS and HTTP",
    )


async def probe_origin_ips(
    candidate_ips: List[str],
    domain: str,
    max_concurrent: int = ORIGIN_PROBE_CONCURRENCY,
) -> List[OriginProbeResult]:
    """Probe candidate origin IPs with SNI/Host-header spoofing.

    Connects to each raw IP while setting ``Host: <domain>`` to reach
    the backend directly, bypassing CDN/WAF edge protection.
    """
    if not candidate_ips or not domain:
        return []

    ssl_ctx = _create_sni_ssl_context()
    sem = asyncio.Semaphore(max_concurrent)
    timeout = aiohttp.ClientTimeout(
        total=ORIGIN_PROBE_TIMEOUT_TOTAL,
        connect=ORIGIN_PROBE_TIMEOUT_CONNECT,
    )
    connector = aiohttp.TCPConnector(
        limit=max_concurrent,
        limit_per_host=2,
        ssl=ssl_ctx,
        enable_cleanup_closed=True,
    )

    async def bounded(session: aiohttp.ClientSession, ip: str) -> OriginProbeResult:
        async with sem:
            try:
                return await _probe_origin_ip(session, ip, domain, ssl_ctx)
            except Exception as exc:
                return OriginProbeResult(
                    ip=ip, domain=domain, reachable=False,
                    error=str(exc)[:200],
                )

    async with aiohttp.ClientSession(
        timeout=timeout, connector=connector, headers=S3_REQUEST_HEADERS,
    ) as session:
        results = await asyncio.gather(
            *(bounded(session, ip) for ip in candidate_ips),
            return_exceptions=True,
        )

    out: List[OriginProbeResult] = []
    for item in results:
        if isinstance(item, OriginProbeResult):
            out.append(item)
        elif isinstance(item, Exception):
            logger.warning("Origin probe exception: %s", item)
    return out
