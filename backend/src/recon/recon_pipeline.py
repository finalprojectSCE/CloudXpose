"""7-stage S3 reconnaissance pipeline (Red Team methodology) — Full Throttle.

DNS-only routing: Stages 1-5 use pure DNS resolution (no HTTP against the
target's Cloudflare WAF).  Stage 6 probes cloud providers (AWS) directly
via aiohttp with strict timeouts.  Stage 7 performs Hybrid Risk Analysis
(Static + GenAI) on every exposed bucket.

Sequential stage map:
    Stage 1 — Active DNS enumeration + Chaos API (ProjectDiscovery).
    Stage 2 — Favicon MMH3 hashing → Shodan → Candidate Origin IPs.
    Stage 3 — TI / Passive DNS (crt.sh + wayback) + Permutation engine.
    Stage 4 — Deterministic fuzzing + JS scraping.
    Stage 5 — DNS resolution + CNAME hunting (wildcard intersection filter).
    Stage 6 — S3 exposure probing + SNI-spoofed origin IP probing.
    Stage 7 — Hybrid Risk Analysis (static file triage + Gemini LLM).
"""
from __future__ import annotations

import json as _json
import time as _time
import logging
from pathlib import Path
from dataclasses import asdict, dataclass, field
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlparse
import asyncio
import re

import httpx

from .dns_resolver import DNSResolver
from .candidate_generator import generate_deterministic_s3_candidates
from .chaos_client import query_chaos_subdomains
from .favicon_hasher import FaviconOriginResult, discover_origin_ips_via_favicon
from .js_scraper import (
    discover_live_subdomains,
    extract_bucket_candidates_from_s3_urls,
    scrape_s3_urls_from_live_subdomains,
)
from .permutation_engine import generate_permutations, resolve_permutations
from .target_scope import build_target_aliases, extract_base_keyword, is_host_in_target_scope
from .dns_config import (
    DNS_CONCURRENCY,
    RateLimiter,
    create_aiodns_resolver,
    detect_wildcard_ips,
    is_wildcard_hit,
    resolve_with_retry,
)
from ..scan.crt_scanner import query_crtsh_subdomains
from ..scan.bucket_prober import (
    BucketProbeResult,
    OriginProbeResult,
    probe_buckets_async,
    probe_origin_ips,
)
from ..ai.hybrid_risk_analyzer import BucketRiskAnalysis, analyze_bucket_risk
from ..config import settings

AGGRESSIVE_TIMEOUT = 2.0
logger = logging.getLogger("recon_pipeline")

# Silent-failure counters: low timeouts on external OSINT sources drop data
# without bubbling an error to the user. Incrementing per source lets the
# reliability report quantify how often this happens.
# Keys: "wayback_timeout", "wayback_error", "dns_bulk_timeout".
SILENT_FAILURES: Dict[str, int] = {}


def _bump_silent_failure(kind: str) -> None:
    SILENT_FAILURES[kind] = SILENT_FAILURES.get(kind, 0) + 1


def snapshot_silent_failures() -> Dict[str, int]:
    """Return a copy of the counters and reset them.

    Reproducibility runs call this between iterations so each snapshot
    carries the counts attributable to that specific run.
    """
    snap = dict(SILENT_FAILURES)
    SILENT_FAILURES.clear()
    return snap

S3_CNAME_RE = re.compile(
    r"^(?P<bucket>[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\.(?:s3(?:[.-]website-[a-z0-9-]+)?(?:\.[a-z0-9-]+)?|s3-website-[a-z0-9-]+)\.amazonaws\.com$",
    re.IGNORECASE,
)

WAYBACK_CDX_URL = "https://web.archive.org/cdx/search/cdx"


# ---------------------------------------------------------------------------
# Result data classes  (Stage 1 … Stage 7, strictly sequential)
# ---------------------------------------------------------------------------
@dataclass
class Stage1Result:
    """Stage 1: Active DNS + Chaos API."""
    active_subdomains: List[str] = field(default_factory=list)
    chaos_subdomains: List[str] = field(default_factory=list)


@dataclass
class Stage2Result:
    """Stage 2: Origin IP discovery via favicon hashing."""
    favicon_hash: Optional[int] = None
    favicon_url: Optional[str] = None
    candidate_origin_ips: List[str] = field(default_factory=list)
    shodan_total_results: int = 0
    error: Optional[str] = None


@dataclass
class Stage3Result:
    """Stage 3: Passive DNS (crt.sh + wayback) + permutation engine."""
    crtsh_subdomains: List[str] = field(default_factory=list)
    wayback_subdomains: List[str] = field(default_factory=list)
    merged_subdomains: List[str] = field(default_factory=list)
    permutation_candidates_generated: int = 0
    permutation_new_live: int = 0
    wildcard_probe_count: int = 0
    wildcard_ips: List[str] = field(default_factory=list)


@dataclass
class Stage4Result:
    """Stage 4: Deterministic fuzzing + JS scraping."""
    bucket_candidates: List[str] = field(default_factory=list)
    custom_subdomain_candidates: List[str] = field(default_factory=list)
    live_subdomains_for_js: List[str] = field(default_factory=list)
    js_extracted_s3_urls: List[str] = field(default_factory=list)
    js_extracted_buckets: List[str] = field(default_factory=list)


@dataclass
class ResolvedHost:
    host: str
    ip_addresses: List[str] = field(default_factory=list)
    cname_target: Optional[str] = None
    is_live: bool = False
    aws_s3_cname_match: bool = False
    bucket_from_cname: Optional[str] = None
    is_wildcard: bool = False


@dataclass
class Stage5Result:
    """Stage 5: DNS resolution + CNAME hunting."""
    resolved_hosts: List[ResolvedHost] = field(default_factory=list)
    live_hosts: List[str] = field(default_factory=list)
    aws_s3_cname_hosts: List[str] = field(default_factory=list)
    cname_extracted_buckets: List[str] = field(default_factory=list)
    wildcard_filtered_count: int = 0


@dataclass
class BucketExposure:
    bucket: str
    status: str
    http_status: int
    reason: str
    discoverySource: str


@dataclass
class Stage6Result:
    """Stage 6: S3 bucket probing + origin IP SNI spoofing."""
    exposed_assets: List[BucketExposure] = field(default_factory=list)
    misses_and_errors: List[BucketExposure] = field(default_factory=list)
    probe_results: List[Dict] = field(default_factory=list)
    origin_probe_results: List[Dict] = field(default_factory=list)


@dataclass
class Stage7Result:
    """Stage 7: Hybrid Risk Analysis (Static + GenAI)."""
    bucket_analyses: List[Dict[str, Any]] = field(default_factory=list)
    buckets_analyzed: int = 0
    buckets_with_sensitive_files: int = 0
    executive_summary_markdown: str = ""


@dataclass
class ReconPipelineResult:
    domain: str
    stage1: Stage1Result
    stage2: Stage2Result
    stage3: Stage3Result
    stage4: Stage4Result
    stage5: Stage5Result
    stage6: Stage6Result
    stage7: Stage7Result
    execution_metrics: Dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> Dict:
        return asdict(self)

    def to_json(self, indent: int = 2) -> str:
        """Structured JSON report of all findings."""
        exposed_assets = self.stage6.exposed_assets
        misses_and_errors = self.stage6.misses_and_errors
        all_stage6_results = exposed_assets + misses_and_errors
        report = {
            "target_domain": self.domain,
            "valid_subdomains": self.stage3.merged_subdomains,
            "wildcard_ips": self.stage3.wildcard_ips,
            "origin_ips": self.stage2.candidate_origin_ips,
            "favicon_hash": self.stage2.favicon_hash,
            "exposed_assets": [asdict(b) for b in exposed_assets],
            "misses_and_errors": [asdict(b) for b in misses_and_errors],
            "origin_probe_results": self.stage6.origin_probe_results,
            "hybrid_risk_analyses": self.stage7.bucket_analyses,
            "stage_summaries": {
                "stage1_dns_enumeration": len(self.stage1.active_subdomains),
                "stage1_chaos_subdomains": len(self.stage1.chaos_subdomains),
                "stage2_origin_ips": len(self.stage2.candidate_origin_ips),
                "stage3_merged_subdomains": len(self.stage3.merged_subdomains),
                "stage3_wildcard_ips_count": len(self.stage3.wildcard_ips),
                "stage4_bucket_candidates": len(self.stage4.bucket_candidates),
                "stage5_live_hosts": len(self.stage5.live_hosts),
                "stage5_wildcard_filtered": self.stage5.wildcard_filtered_count,
                "stage6_buckets_probed": len(all_stage6_results),
                "stage6_exposed": sum(1 for b in exposed_assets if b.status == "EXPOSED"),
                "stage6_access_denied": sum(1 for b in exposed_assets if b.status == "ACCESS_DENIED"),
                "stage6_not_found": sum(1 for b in misses_and_errors if b.status == "NOT_FOUND"),
                "stage7_buckets_analyzed": self.stage7.buckets_analyzed,
                "stage7_sensitive_found": self.stage7.buckets_with_sensitive_files,
            },
            "execution_metrics": self.execution_metrics,
        }
        return _json.dumps(report, indent=indent, ensure_ascii=False)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
async def _emit_progress(
    cb: Optional[Callable[[Dict[str, Any]], Awaitable[None]]],
    message: str,
) -> None:
    logger.info("%s", message)
    if cb is not None:
        await cb({"type": "log", "message": message})


async def _emit_progress_payload(
    cb: Optional[Callable[[Dict[str, Any]], Awaitable[None]]],
    payload: Dict[str, Any],
) -> None:
    if cb is not None:
        await cb(payload)


async def generate_executive_summary(pipeline_result: "ReconPipelineResult") -> str:
    """Generate a professional markdown executive summary via Gemini."""
    payload = {
        "domain": pipeline_result.domain,
        "stage_summaries": {
            "stage1_subdomains": len(pipeline_result.stage1.active_subdomains),
            "stage1_chaos_subdomains": len(pipeline_result.stage1.chaos_subdomains),
            "stage2_origin_ips": len(pipeline_result.stage2.candidate_origin_ips),
            "stage3_merged_subdomains": len(pipeline_result.stage3.merged_subdomains),
            "stage3_permutation_candidates": pipeline_result.stage3.permutation_candidates_generated,
            "stage3_permutation_new_live": pipeline_result.stage3.permutation_new_live,
            "stage4_bucket_candidates": len(pipeline_result.stage4.bucket_candidates),
            "stage5_live_hosts": len(pipeline_result.stage5.live_hosts),
            "stage6_total_buckets": len(pipeline_result.stage6.exposed_assets)
            + len(pipeline_result.stage6.misses_and_errors),
            "stage6_exposed": sum(1 for b in pipeline_result.stage6.exposed_assets if b.status == "EXPOSED"),
            "stage6_access_denied": sum(
                1 for b in pipeline_result.stage6.exposed_assets if b.status == "ACCESS_DENIED"
            ),
            "stage6_not_found": sum(
                1 for b in pipeline_result.stage6.misses_and_errors if b.status == "NOT_FOUND"
            ),
            "stage7_buckets_analyzed": pipeline_result.stage7.buckets_analyzed,
            "stage7_sensitive_buckets": pipeline_result.stage7.buckets_with_sensitive_files,
        },
        "execution_metrics": pipeline_result.execution_metrics,
        "hybrid_risk_analyses": pipeline_result.stage7.bucket_analyses,
    }
    payload_json = _json.dumps(payload, ensure_ascii=False)
    prompt = (
        "You are a Senior Security Consultant. I am providing you with the raw output "
        "metrics and findings from an automated AWS S3 OSINT reconnaissance scan. "
        "Please write a professional, detailed 'Executive Summary' report in Markdown format. "
        "The report should include: 1. Scan Overview & Scope (numbers of subdomains, "
        "permutations checked). 2. Execution Performance (metrics/times). "
        "3. Key Findings & Risk Posture (based on the exposed buckets and AI risk analysis). "
        "Do not output JSON, output a clean, highly professional Markdown report.\n\n"
        f"RAW_SCAN_DATA:\n{payload_json}"
    )

    def _sync_generate() -> Optional[str]:
        try:
            from google import genai as google_genai  # type: ignore
        except Exception:
            logger.warning("google-genai is unavailable; using fallback executive summary.")
            return None
        api_key = settings.gemini_api_key or settings.google_api_key
        if not api_key:
            logger.warning("GEMINI_API_KEY/GOOGLE_API_KEY missing; using fallback executive summary.")
            return None
        from ..config import get_gemini_models
        for model_name in get_gemini_models():
            try:
                client = google_genai.Client(api_key=api_key)
                response = client.models.generate_content(model=model_name, contents=prompt)
                text = (getattr(response, "text", "") or "").strip()
                if text:
                    return text
            except Exception as exc:
                logger.warning("Executive summary generation failed on %s: %s", model_name, exc)
        return None

    generated = await asyncio.to_thread(_sync_generate)
    if generated:
        return generated
    return (
        f"# Executive Summary\n\n"
        f"## Scan Overview & Scope\n"
        f"- Target domain: `{pipeline_result.domain}`\n"
        f"- Stage 1 discovered {len(pipeline_result.stage1.active_subdomains)} active subdomains.\n"
        f"- Stage 3 merged {len(pipeline_result.stage3.merged_subdomains)} subdomains and tested "
        f"{pipeline_result.stage3.permutation_candidates_generated} permutations.\n\n"
        f"## Execution Performance\n"
        f"- Runtime metrics: `{_json.dumps(pipeline_result.execution_metrics, ensure_ascii=False)}`\n\n"
        f"## Key Findings & Risk Posture\n"
        f"- Exposed buckets: {sum(1 for b in pipeline_result.stage6.exposed_assets if b.status == 'EXPOSED')}\n"
        f"- Access denied buckets: {sum(1 for b in pipeline_result.stage6.exposed_assets if b.status == 'ACCESS_DENIED')}\n"
        f"- Not found buckets: {sum(1 for b in pipeline_result.stage6.misses_and_errors if b.status == 'NOT_FOUND')}\n"
        f"- Stage 7 analyzed {pipeline_result.stage7.buckets_analyzed} exposed bucket(s), with "
        f"{pipeline_result.stage7.buckets_with_sensitive_files} flagged for sensitive content.\n"
    )


def _unique(seq: Iterable[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in seq:
        x = (item or "").strip().lower().rstrip(".")
        if not x or x in seen:
            continue
        seen.add(x)
        out.append(x)
    return out


def _extract_host_from_url(url: str) -> Optional[str]:
    try:
        parsed = urlparse(url)
        return (parsed.hostname or "").lower() or None
    except Exception:
        return None


def _extract_bucket_from_s3_cname(cname: str) -> Optional[str]:
    c = (cname or "").strip().lower().rstrip(".")
    m = S3_CNAME_RE.match(c)
    if not m:
        return None
    return m.group("bucket")


def _bucket_exposure_from_probe(
    bucket: str,
    probe: Optional[BucketProbeResult],
    discovery_source: str,
) -> BucketExposure:
    if probe is None:
        return BucketExposure(
            bucket=bucket, status="NOT_FOUND", http_status=0,
            reason="No probe result", discoverySource=discovery_source,
        )
    err = probe.list_error or ""
    err_l = err.lower()
    if "nxdomain" in err_l or "does not exist" in err_l:
        return BucketExposure(
            bucket=bucket, status="NOT_FOUND", http_status=404,
            reason=err or "DNS: NXDOMAIN — bucket does not exist",
            discoverySource=discovery_source,
        )
    if "dns prefilter" in err_l or "not resolvable" in err_l:
        return BucketExposure(
            bucket=bucket, status="NOT_FOUND", http_status=0,
            reason=err or "DNS: not resolvable", discoverySource=discovery_source,
        )
    if probe.exposed:
        if probe.http_status == 200 and probe.object_keys:
            reason = "ListBucketResult / listing confirmed"
        elif probe.http_status == 200:
            reason = probe.list_error or "Bucket listable (HTTP 200)"
        else:
            reason = probe.list_error or "Public object read or listing confirmed"
        return BucketExposure(
            bucket=bucket, status="EXPOSED", http_status=probe.http_status or 200,
            reason=reason[:240], discoverySource=discovery_source,
        )
    if probe.http_status == 403:
        return BucketExposure(
            bucket=bucket, status="ACCESS_DENIED", http_status=403,
            reason="AccessDenied / list denied (403)", discoverySource=discovery_source,
        )
    if probe.http_status == 404:
        return BucketExposure(
            bucket=bucket, status="NOT_FOUND", http_status=404,
            reason="Not found (404)", discoverySource=discovery_source,
        )
    return BucketExposure(
        bucket=bucket, status="UNKNOWN", http_status=probe.http_status,
        reason=(probe.list_error or f"HTTP {probe.http_status}")[:240],
        discoverySource=discovery_source,
    )


async def _query_wayback_subdomains(domain: str) -> List[str]:
    params = {"url": f"*.{domain}/*", "output": "json", "fl": "original", "collapse": "urlkey"}
    try:
        async with httpx.AsyncClient(follow_redirects=True, verify=False, timeout=AGGRESSIVE_TIMEOUT) as client:
            resp = await client.get(WAYBACK_CDX_URL, params=params)
        if resp.status_code != 200:
            _bump_silent_failure("wayback_http_non200")
            return []
        data = resp.json()
        if not isinstance(data, list):
            return []
        hosts: List[str] = []
        for row in data[1:]:
            if not row:
                continue
            original = row[0] if isinstance(row, list) else str(row)
            host = _extract_host_from_url(str(original))
            if host and host.endswith(domain):
                hosts.append(host)
        return _unique(hosts)
    except httpx.TimeoutException:
        _bump_silent_failure("wayback_timeout")
        return []
    except Exception:
        _bump_silent_failure("wayback_error")
        return []


def _tokenize_subdomain_labels(subdomains: List[str], domain: str) -> List[str]:
    labels: List[str] = []
    for s in subdomains:
        ss = s.lower()
        if is_host_in_target_scope(ss, domain) and ss != domain:
            left = ss[: -(len(domain) + 1)]
            labels.extend([p for p in left.split(".") if p])
    return _unique(labels)


def _fuzz_custom_subdomains(domain: str, merged_subdomains: List[str], max_items: int = 400) -> List[str]:
    env_words = ["dev", "prod", "production", "staging", "uat", "qa", "test", "preprod"]
    base_words = ["assets", "cdn", "media", "files", "static", "storage", "backup", "logs", "s3", "bucket"]
    labels = _tokenize_subdomain_labels(merged_subdomains, domain)
    domain_root = domain.split(".")[0]
    labels = _unique([domain_root] + labels)
    out: List[str] = []
    for env in env_words:
        out.append(f"{env}.{domain}")
        for lbl in labels:
            out.append(f"{env}-{lbl}.{domain}")
            out.append(f"{lbl}-{env}.{domain}")
            out.append(f"{env}.{lbl}.{domain}")
            out.append(f"{lbl}.{env}.{domain}")
    for word in base_words:
        out.append(f"{word}.{domain}")
        for lbl in labels:
            out.append(f"{word}-{lbl}.{domain}")
            out.append(f"{lbl}-{word}.{domain}")
    return _unique(out)[:max_items]


# ---------------------------------------------------------------------------
# Stage 5 resolution with wildcard intersection filtering
# ---------------------------------------------------------------------------
async def _resolve_one_host_robust(
    resolver,
    host: str,
    limiter: RateLimiter,
    wildcard_ips: frozenset,
) -> ResolvedHost:
    await limiter.acquire()
    try:
        cname_target: Optional[str] = None
        ip_addresses: List[str] = []
        cname_result = await resolve_with_retry(resolver, host, "CNAME")
        if cname_result:
            cname_target = str(cname_result.cname).rstrip(".")
        a_result = await resolve_with_retry(resolver, host, "A")
        if a_result:
            ip_addresses = [r.host for r in a_result]

        # Union Algorithm intersection check: discard if any IP overlaps wildcard set
        ip_set = set(ip_addresses)
        is_wc = is_wildcard_hit(ip_set, wildcard_ips) if wildcard_ips else False

        bucket_from_cname = _extract_bucket_from_s3_cname(cname_target or "")
        return ResolvedHost(
            host=host,
            ip_addresses=ip_addresses,
            cname_target=cname_target,
            is_live=bool(ip_addresses or cname_target) and not is_wc,
            aws_s3_cname_match=bucket_from_cname is not None,
            bucket_from_cname=bucket_from_cname,
            is_wildcard=is_wc,
        )
    finally:
        limiter.release()


async def _resolve_bulk_fast(
    hosts: List[str],
    wildcard_ips: frozenset = frozenset(),
    max_concurrency: int = DNS_CONCURRENCY,
) -> List[ResolvedHost]:
    resolver = create_aiodns_resolver()
    limiter = RateLimiter(queries_per_second=80.0)
    tasks = [
        _resolve_one_host_robust(resolver, h, limiter, wildcard_ips)
        for h in hosts
    ]
    return await asyncio.gather(*tasks, return_exceptions=False)


# ---------------------------------------------------------------------------
# Main pipeline
# ---------------------------------------------------------------------------
async def run_s3_recon_pipeline(
    domain: str,
    progress_cb: Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None,
    send_update: Optional[Callable[[str, Dict[str, Any]], Awaitable[None]]] = None,
    scan_profile: str = "full",
) -> ReconPipelineResult:
    target = (domain or "").strip().lower().lstrip(".")
    if not target:
        raise ValueError("Domain cannot be empty")
    target_keyword = extract_base_keyword(target)
    if not target_keyword:
        raise ValueError("Failed to extract base keyword from target")
    target_aliases = build_target_aliases(target)

    # Bridge structured pipeline progress to websocket-style event callbacks
    # without changing stage execution flow.
    if send_update is not None:
        original_progress_cb = progress_cb

        async def _progress_bridge(payload: Dict[str, Any]) -> None:
            if original_progress_cb is not None:
                await original_progress_cb(payload)

            payload_type = str(payload.get("type") or "").strip().lower()
            message = str(payload.get("message") or "")
            stage_num: Optional[int] = None
            m = re.search(r"\bstage\s+([1-7])\b", message, flags=re.IGNORECASE)
            if m:
                stage_num = int(m.group(1))

            if payload_type == "log":
                event_payload: Dict[str, Any] = {"message": message}
                if stage_num is not None:
                    event_payload["stage"] = stage_num
                await send_update("progress", event_payload)
                return

            event_payload = dict(payload)
            if stage_num is not None and "stage" not in event_payload:
                event_payload["stage"] = stage_num
            await send_update(payload_type or "progress", event_payload)

        progress_cb = _progress_bridge

    _metrics: Dict[str, float] = {}
    _total_start = _time.time()

    # ==================================================================
    # STAGE 1 — Active DNS Enumeration + Chaos API
    # ==================================================================
    _s1_start = _time.time()

    # Pre-Stage: Wildcard DNS detection — Union Algorithm
    await _emit_progress(
        progress_cb,
        "Wildcard detection: probing 10 high-entropy random subdomains (Union Algorithm)...",
    )
    wc = await detect_wildcard_ips(target, probe_count=10)
    if wc.wildcard_ips:
        await _emit_progress(
            progress_cb,
            f"Wildcard DNS Union: {len(wc.wildcard_ips)} shared IP(s) "
            f"({', '.join(sorted(wc.wildcard_ips))}). "
            "Intersection filter active for all subsequent resolution stages.",
        )
    else:
        await _emit_progress(progress_cb, "Wildcard detection: no wildcard DNS found. Proceeding normally.")

    await _emit_progress(progress_cb, "Stage 1: DNS Enumeration + Chaos API started...")

    async def _stage1_dns():
        resolver = DNSResolver(timeout=AGGRESSIVE_TIMEOUT, concurrency=DNS_CONCURRENCY)
        return await resolver.discover_subdomains_async(target)

    dns_task = asyncio.create_task(_stage1_dns())
    chaos_task = asyncio.create_task(query_chaos_subdomains(target))

    stage1_records, chaos_subs = await asyncio.gather(dns_task, chaos_task)

    stage1_subdomains = _unique(r.subdomain for r in stage1_records)
    chaos_subdomains = _unique(chaos_subs)

    stage1 = Stage1Result(
        active_subdomains=stage1_subdomains,
        chaos_subdomains=chaos_subdomains,
    )
    await _emit_progress(
        progress_cb,
        f"Stage 1 completed: {len(stage1_subdomains)} subdomains, "
        f"{len(chaos_subdomains)} from Chaos API.",
    )

    _metrics["stage_1"] = round(_time.time() - _s1_start, 2)

    # ==================================================================
    # STAGE 2 — Favicon MMH3 Hashing → Shodan Origin IP Discovery
    # ==================================================================
    _s2_start = _time.time()

    await _emit_progress(
        progress_cb,
        "Stage 2: Fetching favicon.ico for MMH3 hashing → Shodan origin IP lookup...",
    )
    favicon_result: FaviconOriginResult = await discover_origin_ips_via_favicon(target)
    stage2 = Stage2Result(
        favicon_hash=favicon_result.favicon_hash,
        favicon_url=favicon_result.favicon_url,
        candidate_origin_ips=favicon_result.candidate_origin_ips,
        shodan_total_results=favicon_result.shodan_total_results,
        error=favicon_result.error,
    )
    if favicon_result.candidate_origin_ips:
        await _emit_progress(
            progress_cb,
            f"Stage 2 completed: MMH3 hash={favicon_result.favicon_hash} → "
            f"{len(favicon_result.candidate_origin_ips)} candidate origin IP(s) from Shodan.",
        )
    else:
        msg = favicon_result.error or "No origin IPs found"
        await _emit_progress(progress_cb, f"Stage 2 completed: {msg}.")

    _metrics["stage_2"] = round(_time.time() - _s2_start, 2)

    # ==================================================================
    # STAGE 3 — Passive DNS + Permutation Engine
    # ==================================================================
    _s3_start = _time.time()

    await _emit_progress(progress_cb, "Stage 3: Fetching from crt.sh, wayback, and merging Chaos data...")
    crt_subs, wayback_subs = await asyncio.gather(
        query_crtsh_subdomains(target),
        _query_wayback_subdomains(target),
    )
    merged_subdomains = _unique(
        stage1_subdomains + chaos_subdomains + crt_subs + wayback_subs,
    )
    stage3 = Stage3Result(
        crtsh_subdomains=_unique(crt_subs),
        wayback_subdomains=_unique(wayback_subs),
        merged_subdomains=merged_subdomains,
        wildcard_probe_count=10,
        wildcard_ips=sorted(wc.wildcard_ips),
    )
    await _emit_progress_payload(
        progress_cb,
        {
            "type": "stage3_source_counts",
            "stage": "Stage 3",
            "message": "Stage 3 source contribution breakdown ready.",
            "counts": {
                "crtsh": len(stage3.crtsh_subdomains),
                "wayback": len(stage3.wayback_subdomains),
                "chaos": len(chaos_subdomains),
                "dns_enum": len(stage1_subdomains),
            },
            "merged_total": len(stage3.merged_subdomains),
            "wildcard_ips": sorted(wc.wildcard_ips),
        },
    )
    await _emit_progress(
        progress_cb,
        f"Stage 3: Passive intel completed ({len(merged_subdomains)} merged subdomains).",
    )

    # Stage 3 sub-phase: Permutation & Alteration Engine (DNS-only)
    await _emit_progress(progress_cb, "Stage 3: Generating subdomain permutations...")
    permutation_candidates = generate_permutations(
        subdomains=merged_subdomains,
        target_domain=target,
        max_total=2000,
    )
    await _emit_progress(
        progress_cb,
        f"Stage 3: Resolving {len(permutation_candidates)} permutations (DNS only)...",
    )
    permutation_live = await resolve_permutations(permutation_candidates)
    new_from_permutation = [h for h in permutation_live if h not in set(merged_subdomains)]
    merged_subdomains = _unique(merged_subdomains + new_from_permutation)
    stage3.permutation_candidates_generated = len(permutation_candidates)
    stage3.permutation_new_live = len(new_from_permutation)
    stage3.merged_subdomains = merged_subdomains
    await _emit_progress(
        progress_cb,
        f"Stage 3 completed: {len(new_from_permutation)} new live "
        f"subdomains from permutations ({len(permutation_candidates)} tested).",
    )

    _metrics["stage_3"] = round(_time.time() - _s3_start, 2)

    # ------------------------------------------------------------------
    # Early exit: Passive Recon Only (stages 1-3)
    # ------------------------------------------------------------------
    if scan_profile == "passive":
        _metrics["total_runtime"] = round(_time.time() - _total_start, 2)
        await _emit_progress(
            progress_cb,
            f"Passive recon completed. {len(merged_subdomains)} subdomains discovered.",
        )
        return ReconPipelineResult(
            domain=target, stage1=stage1, stage2=stage2, stage3=stage3,
            stage4=Stage4Result(), stage5=Stage5Result(),
            stage6=Stage6Result(), stage7=Stage7Result(),
            execution_metrics=_metrics,
        )

    # ==================================================================
    # STAGE 4 — Deterministic Fuzzing + JS Scraping
    # ==================================================================
    _s4_start = _time.time()

    await _emit_progress(progress_cb, "Stage 4: Filtering wildcard hosts and discovering live subdomains...")
    live_for_js = await discover_live_subdomains(merged_subdomains, wildcard_ips=wc.wildcard_ips)
    await _emit_progress(
        progress_cb,
        f"Stage 4: Scraping JS/resources from {len(live_for_js)} live subdomains "
        f"(skipped {len(merged_subdomains) - len(live_for_js)} wildcard/dead hosts)...",
    )
    js_s3_urls = await scrape_s3_urls_from_live_subdomains(live_for_js)
    js_extracted_buckets = extract_bucket_candidates_from_s3_urls(
        js_s3_urls, target_keyword=target_keyword, aliases=target_aliases,
    )
    await _emit_progress(
        progress_cb,
        f"Stage 4: JS scraping completed ({len(js_s3_urls)} S3 URLs extracted).",
    )

    bucket_candidates = generate_deterministic_s3_candidates(
        domain=target, subdomains=merged_subdomains, discovered_bucket_hosts=[], max_items=250,
    )
    custom_subdomain_candidates = _fuzz_custom_subdomains(
        domain=target, merged_subdomains=merged_subdomains, max_items=400,
    )
    stage4_bucket_candidates = _unique(bucket_candidates + js_extracted_buckets)
    stage4 = Stage4Result(
        bucket_candidates=stage4_bucket_candidates,
        custom_subdomain_candidates=custom_subdomain_candidates,
        live_subdomains_for_js=live_for_js,
        js_extracted_s3_urls=js_s3_urls,
        js_extracted_buckets=js_extracted_buckets,
    )
    await _emit_progress(
        progress_cb,
        f"Stage 4 completed: {len(stage4_bucket_candidates)} total bucket candidates.",
    )

    _metrics["stage_4"] = round(_time.time() - _s4_start, 2)

    # ==================================================================
    # STAGE 5 — DNS Resolution + CNAME Hunting
    # ==================================================================
    _s5_start = _time.time()

    await _emit_progress(progress_cb, "Stage 5: Resolving DNS records and hunting CNAME -> S3...")
    candidates_for_resolution = _unique(merged_subdomains + custom_subdomain_candidates)
    candidates_for_resolution = [h for h in candidates_for_resolution if is_host_in_target_scope(h, target)]
    resolved_hosts = await _resolve_bulk_fast(
        hosts=candidates_for_resolution,
        wildcard_ips=wc.wildcard_ips,
        max_concurrency=DNS_CONCURRENCY,
    )

    wildcard_filtered_count = sum(1 for r in resolved_hosts if r.is_wildcard)
    live_hosts = _unique(r.host for r in resolved_hosts if r.is_live)
    aws_s3_cname_hosts = _unique(r.host for r in resolved_hosts if r.aws_s3_cname_match)
    cname_extracted_buckets = _unique(r.bucket_from_cname for r in resolved_hosts if r.bucket_from_cname)
    stage5 = Stage5Result(
        resolved_hosts=resolved_hosts, live_hosts=live_hosts,
        aws_s3_cname_hosts=aws_s3_cname_hosts,
        cname_extracted_buckets=cname_extracted_buckets,
        wildcard_filtered_count=wildcard_filtered_count,
    )
    await _emit_progress(
        progress_cb,
        f"Stage 5 completed: {len(live_hosts)} live hosts, "
        f"{len(cname_extracted_buckets)} CNAME buckets, "
        f"{wildcard_filtered_count} wildcard-filtered.",
    )

    _metrics["stage_5"] = round(_time.time() - _s5_start, 2)

    # ------------------------------------------------------------------
    # Early exit: Dry-Run / Generation Only (stages 1-5, skip probing)
    # ------------------------------------------------------------------
    if scan_profile == "dryrun":
        _metrics["total_runtime"] = round(_time.time() - _total_start, 2)
        await _emit_progress(
            progress_cb,
            f"Dry-run completed. {len(stage4.bucket_candidates)} bucket candidates "
            f"generated, {len(live_hosts)} live hosts resolved. Stages 6-7 skipped.",
        )
        return ReconPipelineResult(
            domain=target, stage1=stage1, stage2=stage2, stage3=stage3,
            stage4=stage4, stage5=stage5,
            stage6=Stage6Result(), stage7=Stage7Result(),
            execution_metrics=_metrics,
        )

    # ==================================================================
    # STAGE 6 — S3 Bucket Probing + Origin IP SNI Spoofing
    # ==================================================================
    _s6_start = _time.time()

    await _emit_progress(progress_cb, "Stage 6: Probing S3 bucket exposure...")
    final_bucket_targets = _unique(stage4.bucket_candidates + stage5.cname_extracted_buckets)
    cname_set = set(stage5.cname_extracted_buckets)
    js_set = set(stage4.js_extracted_buckets)

    def _source_for_bucket(name: str) -> str:
        if name in cname_set:
            return "CNAME"
        if name in js_set:
            return "JS-Scraping"
        return "Fuzzing"

    probe_results = await probe_buckets_async(bucket_names=final_bucket_targets)
    probe_by_name = {p.name: p for p in probe_results}
    exposures = [
        _bucket_exposure_from_probe(n, probe_by_name.get(n), _source_for_bucket(n))
        for n in final_bucket_targets
    ]

    for exp in exposures:
        if send_update is not None and exp.http_status in (200, 403):
            await send_update(
                "hit",
                {
                    "bucket": exp.bucket,
                    "status": exp.http_status,
                    "status_text": exp.status,
                    "discoverySource": exp.discoverySource,
                },
            )
        # Suppress NOT_FOUND/NXDOMAIN noise from console progress logs.
        if exp.status == "NOT_FOUND" or exp.http_status == 404:
            logger.debug(
                "Stage 6 result: %s -> HTTP %s | status=%s | %s",
                exp.bucket, exp.http_status, exp.status, exp.reason,
            )
            continue
        await _emit_progress(
            progress_cb,
            f"Stage 6 result: {exp.bucket} → HTTP {exp.http_status} "
            f"| status={exp.status} | {exp.reason}",
        )

    exposed_count = sum(1 for e in exposures if e.status == "EXPOSED")
    denied_count = sum(1 for e in exposures if e.status == "ACCESS_DENIED")
    not_found_count = sum(1 for e in exposures if e.status == "NOT_FOUND")
    await _emit_progress(
        progress_cb,
        f"Stage 6: Bucket probing completed ({len(final_bucket_targets)} checked: "
        f"{exposed_count} EXPOSED, {denied_count} ACCESS_DENIED, {not_found_count} NOT_FOUND).",
    )

    # Stage 6 sub-phase: Probe candidate origin IPs with SNI spoofing
    origin_probes: List[OriginProbeResult] = []
    if stage2.candidate_origin_ips:
        await _emit_progress(
            progress_cb,
            f"Stage 6: SNI-spoofing {len(stage2.candidate_origin_ips)} "
            f"candidate origin IPs (Host: {target})...",
        )
        origin_probes = await probe_origin_ips(
            candidate_ips=stage2.candidate_origin_ips,
            domain=target,
        )
        reachable = [p for p in origin_probes if p.reachable and not p.is_cloudflare]
        await _emit_progress(
            progress_cb,
            f"Stage 6: Origin IP probing done — {len(reachable)} non-Cloudflare "
            f"hosts reachable out of {len(origin_probes)} tested.",
        )

    exposed_assets = [
        exp for exp in exposures if exp.status in {"EXPOSED", "ACCESS_DENIED"} and exp.http_status in {200, 403}
    ]
    misses_and_errors = [exp for exp in exposures if exp not in exposed_assets]
    stage6 = Stage6Result(
        exposed_assets=exposed_assets,
        misses_and_errors=misses_and_errors,
        probe_results=[asdict(p) for p in probe_results],
        origin_probe_results=[asdict(p) for p in origin_probes],
    )

    _metrics["stage_6"] = round(_time.time() - _s6_start, 2)

    # ==================================================================
    # STAGE 7 — Hybrid Risk Analysis (Static + GenAI)
    # ==================================================================
    _s7_start = _time.time()

    await _emit_progress(progress_cb, "Stage 7: Running Hybrid Risk Analysis on exposed buckets...")

    exposed_with_keys: List[Tuple[str, List[str]]] = []
    for exp in stage6.exposed_assets:
        if exp.status == "EXPOSED" and exp.http_status == 200:
            probe = probe_by_name.get(exp.bucket)
            if probe and probe.object_keys:
                exposed_with_keys.append((exp.bucket, probe.object_keys))

    bucket_analyses: List[Dict[str, Any]] = []
    sensitive_count = 0

    for bucket_name, keys in exposed_with_keys:
        await _emit_progress(
            progress_cb,
            f"Stage 7: Analyzing {bucket_name} ({len(keys)} objects)...",
        )
        analysis: BucketRiskAnalysis = await analyze_bucket_risk(bucket_name, keys)
        entry = asdict(analysis)
        bucket_analyses.append(entry)
        if analysis.sensitive_files_found:
            sensitive_count += 1
        await _emit_progress(
            progress_cb,
            f"Stage 7 result: {bucket_name} → {analysis.risk_level} "
            f"(score {analysis.risk_score}/10, source: {analysis.analysis_source})",
        )

    stage7 = Stage7Result(
        bucket_analyses=bucket_analyses,
        buckets_analyzed=len(exposed_with_keys),
        buckets_with_sensitive_files=sensitive_count,
    )
    await _emit_progress(
        progress_cb,
        f"Stage 7 completed: {len(exposed_with_keys)} exposed bucket(s) analyzed, "
        f"{sensitive_count} with sensitive files.",
    )

    _metrics["stage_7"] = round(_time.time() - _s7_start, 2)
    _metrics["total_runtime"] = round(_time.time() - _total_start, 2)

    final_result = ReconPipelineResult(
        domain=target,
        stage1=stage1,
        stage2=stage2,
        stage3=stage3,
        stage4=stage4,
        stage5=stage5,
        stage6=stage6,
        stage7=stage7,
        execution_metrics=_metrics,
    )

    executive_summary_md = await generate_executive_summary(final_result)
    final_result.stage7.executive_summary_markdown = executive_summary_md

    summary_path = Path("executive_summary.md")
    try:
        summary_path.write_text(executive_summary_md, encoding="utf-8")
        await _emit_progress(progress_cb, f"Executive summary saved: {summary_path.resolve()}")
    except Exception as exc:
        logger.warning("Failed to write executive summary markdown file: %s", exc)

    # Print final markdown report to console (replaces old count-only summary).
    print("\n" + "=" * 80)
    print("EXECUTIVE SUMMARY")
    print("=" * 80)
    print(executive_summary_md)
    print("=" * 80 + "\n")

    await _emit_progress(progress_cb, "Pipeline completed successfully.")
    return final_result
