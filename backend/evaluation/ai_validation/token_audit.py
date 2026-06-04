"""Measure the true recall cost of the static pre-filter.

Methodology:
  1. Collect the set of probe results the static filter rejected
     (i.e., cases for which the AI was NOT consulted).
  2. Draw a stratified random sample of size N (default 200) across
     severity classes + variant labels so rare classes are represented.
  3. Send each sampled case to Gemini with the full triage prompt.
  4. Report how many of the rejected cases Gemini would have flagged,
     yielding the honest precision/recall tradeoff of the static filter.

Reporting shape (per spec §5):
    "We saved X% of tokens at the cost of missing Y% of medium-risk findings."
"""

from __future__ import annotations

import asyncio
import json
import logging
import random
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional, Sequence

logger = logging.getLogger(__name__)


@dataclass
class FilteredCase:
    """A probe result that the static filter deemed not worth AI triage."""

    bucket_name: str
    http_status: Optional[int]
    status: str
    severity: Optional[str] = None
    variant: Optional[str] = None
    sensitivity_reason: Optional[str] = None
    content_preview: Optional[str] = None
    source_scan_domain: Optional[str] = None

    def to_prompt(self) -> str:
        """Format the case for Gemini — identical prompt shape the pipeline uses."""
        return (
            "You are a cloud-security triage analyst. Classify the following S3 probe "
            "result as one of: CRITICAL, HIGH, MEDIUM, LOW, INFO.\n"
            f"Bucket: {self.bucket_name}\n"
            f"HTTP: {self.http_status}\n"
            f"Status: {self.status}\n"
            f"Domain: {self.source_scan_domain}\n"
            f"Current static severity: {self.severity or 'n/a'}\n"
            f"Sensitivity signal: {self.sensitivity_reason or 'none'}\n"
            f"Content preview: {(self.content_preview or '')[:500]}\n"
            "Answer with a single token from the set above."
        )


@dataclass
class AuditResult:
    sample_size: int
    filter_rejected_count: int
    would_flag_count: int
    would_flag_by_severity: Dict[str, int]
    missed_recall_estimate: float
    token_savings_ratio_claimed: float
    token_savings_ratio_actual: float
    net_recall_cost: float
    per_case: List[dict] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)

    def format_headline(self) -> str:
        return (
            f"We saved {self.token_savings_ratio_actual*100:.1f}% of tokens "
            f"at the cost of missing {self.missed_recall_estimate*100:.1f}% "
            f"of medium-or-higher risk findings."
        )


# ── Sampling ─────────────────────────────────────────────────────────────────

def stratified_sample(
    cases: Sequence[FilteredCase],
    n: int,
    *,
    strata_key: Callable[[FilteredCase], str] = lambda c: (c.severity or "INFO").upper(),
    rng: Optional[random.Random] = None,
) -> List[FilteredCase]:
    """Draw a stratified sample of size ``n`` across strata defined by ``strata_key``.

    Each stratum contributes proportional to its size, with a minimum of 1 case
    per non-empty stratum so rare classes aren't silently dropped.
    """
    rng = rng or random.Random(42)
    if not cases or n <= 0:
        return []

    by_stratum: Dict[str, List[FilteredCase]] = {}
    for c in cases:
        by_stratum.setdefault(strata_key(c), []).append(c)

    total = len(cases)
    picks: List[FilteredCase] = []
    for stratum, items in by_stratum.items():
        share = max(1, round(n * len(items) / total))
        share = min(share, len(items))
        picks.extend(rng.sample(items, share))
    # Trim / top up to exactly n when rounding drifted.
    if len(picks) > n:
        picks = rng.sample(picks, n)
    elif len(picks) < n:
        remainder = [c for c in cases if c not in picks]
        picks.extend(rng.sample(remainder, min(n - len(picks), len(remainder))))
    return picks


# ── Gemini client wrapper ────────────────────────────────────────────────────

_FLAG_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM"}


async def _call_gemini(prompt: str, model: Optional[str] = None) -> str:
    """Thin wrapper around the project's shared Gemini client."""
    from google import genai as google_genai
    from src.config import get_gemini_key, settings

    key = get_gemini_key()
    if model is None:
        model = settings.gemini_audit_model
    if not key:
        raise RuntimeError("GEMINI_API_KEY not set — cannot run Gemini audit.")
    client = google_genai.Client(api_key=key)
    response = await asyncio.to_thread(
        client.models.generate_content, model=model, contents=prompt,
    )
    text = (getattr(response, "text", None) or "").strip().upper()
    # Parse the first severity-like token from the response.
    for token in text.replace(",", " ").split():
        t = token.strip(".:;")
        if t in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}:
            return t
    return "INFO"


# ── Main audit ───────────────────────────────────────────────────────────────

async def audit_filtered_sample(
    rejected_cases: Sequence[FilteredCase],
    *,
    total_probes: int,
    total_filtered_through: int,
    sample_size: int = 200,
    concurrency: int = 5,
    model: Optional[str] = None,
    call_gemini: Optional[Callable[[str], "asyncio.Future[str]"]] = None,
) -> AuditResult:
    """Sample rejected cases, call Gemini, and compute the real cost of filtering.

    Args:
        rejected_cases: cases the static filter dropped before AI triage.
        total_probes: total probes across the pipeline run(s).
        total_filtered_through: probes the static filter let through to AI.
        sample_size: stratified-random audit size (default 200).
        concurrency: parallel Gemini requests.
        model: Gemini model name.
        call_gemini: override for testing; defaults to :func:`_call_gemini`.
    """
    call = call_gemini or (lambda p: _call_gemini(p, model=model))
    sample = stratified_sample(rejected_cases, sample_size)
    sem = asyncio.Semaphore(concurrency)
    per_case: List[dict] = []

    async def _one(case: FilteredCase) -> None:
        async with sem:
            try:
                ai_severity = await call(case.to_prompt())
            except Exception as exc:  # noqa: BLE001
                logger.warning("Gemini call failed for %s: %s", case.bucket_name, exc)
                ai_severity = "ERROR"
            per_case.append({
                "bucket_name": case.bucket_name,
                "static_severity": case.severity,
                "ai_severity": ai_severity,
                "would_be_flagged": ai_severity in _FLAG_SEVERITIES,
            })

    await asyncio.gather(*[_one(c) for c in sample])

    would_flag_count = sum(1 for p in per_case if p["would_be_flagged"])
    by_sev: Dict[str, int] = {}
    for p in per_case:
        sev = p["ai_severity"]
        by_sev[sev] = by_sev.get(sev, 0) + 1

    rejected_total = len(rejected_cases)
    missed_recall = (would_flag_count / len(sample)) if sample else 0.0

    claimed_ratio = (rejected_total / total_probes) if total_probes else 0.0
    actual_ratio = ((rejected_total - would_flag_count * (rejected_total / len(sample))) / total_probes) \
        if (total_probes and sample) else 0.0

    return AuditResult(
        sample_size=len(sample),
        filter_rejected_count=rejected_total,
        would_flag_count=would_flag_count,
        would_flag_by_severity=by_sev,
        missed_recall_estimate=missed_recall,
        token_savings_ratio_claimed=claimed_ratio,
        token_savings_ratio_actual=max(0.0, actual_ratio),
        net_recall_cost=missed_recall,
        per_case=per_case,
    )


# ── Convenience loader ───────────────────────────────────────────────────────

async def load_rejected_cases_from_db(limit: int = 5000) -> List[FilteredCase]:
    """Pull cases the pipeline marked as filter-rejected from ``probe_scans``.

    Heuristic: a probe result is "filter-rejected" when the pipeline did not
    attach an ``ai_severity`` even though it reached the probing stage.
    """
    from src.database import get_db
    db = get_db()
    out: List[FilteredCase] = []
    cursor = db["probe_scans"].find({}, {"_id": 0}).sort("scanned_at", -1).limit(50)
    async for scan in cursor:
        if len(out) >= limit:
            break
        for b in scan.get("results") or []:
            if b.get("ai_severity") is not None:
                continue
            out.append(FilteredCase(
                bucket_name=b.get("name", ""),
                http_status=b.get("httpStatus"),
                status=b.get("status", "UNKNOWN"),
                severity=b.get("severity"),
                variant=b.get("variant"),
                sensitivity_reason=b.get("sensitivity_reason"),
                content_preview=b.get("content_preview"),
                source_scan_domain=scan.get("domain"),
            ))
            if len(out) >= limit:
                break
    return out
