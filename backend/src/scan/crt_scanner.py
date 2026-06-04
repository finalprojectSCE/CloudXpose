"""
Certificate Transparency (crt.sh) scanner for subdomain discovery.

This module is read-only and non-destructive:
- It only performs HTTP/DNS read operations.
- It writes logs strictly under project_root/logs/.
- It does not perform any delete/cleanup/format actions.
"""
from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import dns.asyncresolver
import dns.exception
import dns.resolver
import httpx


CRT_SH_URL = "https://crt.sh/"
CRT_TIMEOUT_SECONDS = 20.0
DNS_TIMEOUT_SECONDS = 5.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_MAX_CONCURRENCY = 25

KNOWN_CLOUD_CNAME_INDICATORS: Dict[str, List[str]] = {
    "AWS": ["s3.amazonaws.com", "cloudfront.net", "amazonaws.com"],
    "Azure": ["blob.core.windows.net", "azureedge.net", "azurewebsites.net"],
    "GCP": ["storage.googleapis.com", "googleusercontent.com", "appspot.com"],
}


@dataclass(frozen=True)
class CNAMEFinding:
    subdomain: str
    cname_target: str
    provider: str


@dataclass(frozen=True)
class CTScanResult:
    target_domain: str
    subdomains: List[str]
    cname_findings: List[CNAMEFinding]


def _project_root() -> Path:
    # backend/src/scan/crt_scanner.py -> parents[3] is project root
    return Path(__file__).resolve().parents[3]


def _logs_dir() -> Path:
    logs = _project_root() / "logs"
    logs.mkdir(parents=True, exist_ok=True)
    return logs


def _logger() -> logging.Logger:
    logger = logging.getLogger("crt_scanner")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    file_handler = logging.FileHandler(_logs_dir() / "crt_scanner.log", encoding="utf-8")
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s %(levelname)s %(name)s - %(message)s")
    )
    logger.addHandler(file_handler)
    logger.propagate = False
    return logger


def _normalize_subdomain(name: str, target_domain: str) -> Optional[str]:
    s = (name or "").strip().lower().rstrip(".")
    if not s:
        return None
    if s.startswith("*."):
        s = s[2:]
    if "*" in s:
        return None
    if not s.endswith(target_domain):
        return None
    return s


def _parse_crt_entries(payload: Any, target_domain: str) -> List[str]:
    if not isinstance(payload, list):
        return []
    out: set[str] = set()
    for row in payload:
        if not isinstance(row, dict):
            continue
        raw = str(row.get("name_value", "")).strip()
        if not raw:
            continue
        # crt.sh can return multi-line names in one record
        for line in raw.splitlines():
            normalized = _normalize_subdomain(line, target_domain)
            if normalized:
                out.add(normalized)
    return sorted(out)


def _safe_parse_json(text: str) -> Any:
    text = (text or "").strip()
    if not text:
        return []
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # Sometimes endpoints may return concatenated JSON objects.
        # Attempt to coerce into a JSON array.
        if text.startswith("{") and text.endswith("}"):
            return [json.loads(text)]
        coerced = "[" + text.replace("}\n{", "},{").replace("}{", "},{") + "]"
        try:
            return json.loads(coerced)
        except Exception:
            return []


async def query_crtsh_subdomains(
    target_domain: str,
    *,
    timeout_seconds: float = CRT_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
) -> List[str]:
    """
    Query crt.sh API and return unique subdomains for target_domain.
    """
    target_domain = target_domain.strip().lower().lstrip(".")
    log = _logger()
    if not target_domain:
        return []

    params = {"q": f"%.{target_domain}", "output": "json"}
    headers = {
        "User-Agent": "cloud-recon-ct-scanner/1.0",
        "Accept": "application/json,text/plain,*/*",
    }

    async with httpx.AsyncClient(follow_redirects=True, verify=False) as client:
        for attempt in range(1, max_retries + 1):
            try:
                resp = await client.get(
                    CRT_SH_URL,
                    params=params,
                    headers=headers,
                    timeout=timeout_seconds,
                )
                # Handle rate limiting / transient server issues with retry + backoff
                if resp.status_code == 429 or 500 <= resp.status_code < 600:
                    wait_s = min(10.0, 1.5 * attempt)
                    log.warning(
                        "crt.sh transient status=%s attempt=%s wait=%.1fs",
                        resp.status_code,
                        attempt,
                        wait_s,
                    )
                    if attempt < max_retries:
                        await asyncio.sleep(wait_s)
                        continue
                    return []

                resp.raise_for_status()
                payload = _safe_parse_json(resp.text)
                subs = _parse_crt_entries(payload, target_domain)
                log.info("crt.sh discovered %d unique subdomains for %s", len(subs), target_domain)
                return subs
            except (httpx.TimeoutException, httpx.HTTPError) as exc:
                wait_s = min(10.0, 1.5 * attempt)
                log.warning(
                    "crt.sh request failed attempt=%s wait=%.1fs error=%s",
                    attempt,
                    wait_s,
                    exc,
                )
                if attempt < max_retries:
                    await asyncio.sleep(wait_s)
                    continue
                return []
            except Exception as exc:
                log.error("Unexpected crt.sh error for %s: %s", target_domain, exc)
                return []
    return []


def _map_provider_from_cname(cname_target: str) -> Optional[str]:
    cname = cname_target.lower()
    for provider, indicators in KNOWN_CLOUD_CNAME_INDICATORS.items():
        if any(ind in cname for ind in indicators):
            return provider
    return None


async def resolve_cloud_cname(
    subdomain: str,
    *,
    timeout_seconds: float = DNS_TIMEOUT_SECONDS,
) -> Optional[CNAMEFinding]:
    """
    Resolve one subdomain CNAME asynchronously and map to known cloud providers.
    Returns None when no CNAME or no cloud indicator is found.
    """
    resolver = dns.asyncresolver.Resolver(configure=True)
    resolver.lifetime = timeout_seconds
    resolver.timeout = timeout_seconds
    try:
        answers = await resolver.resolve(subdomain, "CNAME")
        for answer in answers:
            cname_target = str(answer.target).rstrip(".").lower()
            provider = _map_provider_from_cname(cname_target)
            if provider:
                return CNAMEFinding(
                    subdomain=subdomain,
                    cname_target=cname_target,
                    provider=provider,
                )
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return None
    except Exception:
        return None
    return None


async def resolve_cloud_cnames_bulk(
    subdomains: List[str],
    *,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
    timeout_seconds: float = DNS_TIMEOUT_SECONDS,
) -> List[CNAMEFinding]:
    """
    Resolve CNAME records for discovered subdomains with bounded concurrency.
    """
    log = _logger()
    sem = asyncio.Semaphore(max_concurrency)

    async def worker(name: str) -> Optional[CNAMEFinding]:
        async with sem:
            return await resolve_cloud_cname(name, timeout_seconds=timeout_seconds)

    tasks = [worker(s) for s in subdomains]
    results = await asyncio.gather(*tasks, return_exceptions=True)
    findings: List[CNAMEFinding] = []
    for item in results:
        if isinstance(item, Exception):
            log.warning("CNAME resolve task exception: %s", item)
            continue
        if item is not None:
            findings.append(item)
    log.info("CNAME cloud findings: %d/%d", len(findings), len(subdomains))
    return findings


async def scan_ct_subdomains(
    target_domain: str,
    *,
    crt_timeout_seconds: float = CRT_TIMEOUT_SECONDS,
    dns_timeout_seconds: float = DNS_TIMEOUT_SECONDS,
    max_retries: int = DEFAULT_MAX_RETRIES,
    max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
) -> CTScanResult:
    """
    End-to-end CT scan:
    1) Fetch unique subdomains from crt.sh
    2) Resolve CNAMEs and map to known cloud providers
    """
    subdomains = await query_crtsh_subdomains(
        target_domain,
        timeout_seconds=crt_timeout_seconds,
        max_retries=max_retries,
    )
    cname_findings = await resolve_cloud_cnames_bulk(
        subdomains,
        max_concurrency=max_concurrency,
        timeout_seconds=dns_timeout_seconds,
    )
    return CTScanResult(
        target_domain=target_domain.strip().lower(),
        subdomains=subdomains,
        cname_findings=cname_findings,
    )

