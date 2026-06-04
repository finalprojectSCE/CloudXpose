"""Analytics endpoint: real MongoDB-backed metrics for the System Analytics page."""
from __future__ import annotations

import logging
from statistics import mean
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException

from ..database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(tags=["Analytics"])


# Stage keys persisted by the pipeline's execution_metrics document.
STAGE_KEYS = ["stage_1", "stage_2", "stage_3", "stage_4", "stage_5", "stage_6", "stage_7"]
STAGE_LABELS = {
    "stage_1": "S1 · DNS",
    "stage_2": "S2 · Favicon",
    "stage_3": "S3 · Passive",
    "stage_4": "S4 · Fuzz+JS",
    "stage_5": "S5 · Resolve",
    "stage_6": "S6 · S3 Probe",
    "stage_7": "S7 · AI Risk",
}
STAGE_COLORS = {
    "stage_1": "#10b981",
    "stage_2": "#14b8a6",
    "stage_3": "#3b82f6",
    "stage_4": "#8b5cf6",
    "stage_5": "#f59e0b",
    "stage_6": "#ef4444",
    "stage_7": "#ec4899",
}


# ─── Helpers ────────────────────────────────────────────────────────────

def _percentile(values: List[float], p: float) -> float:
    if not values:
        return 0.0
    sorted_vals = sorted(values)
    k = max(0, min(len(sorted_vals) - 1, int(round((p / 100.0) * (len(sorted_vals) - 1)))))
    return float(sorted_vals[k])


def _short_label(iso: str) -> str:
    """Compact timestamp label e.g. '04-18 14:22' (safe on malformed input)."""
    try:
        date, time = iso.replace("Z", "").split("T")
        return f"{date[5:]} {time[:5]}"
    except Exception:
        return iso[:16] if iso else ""


def _truncate_domain(domain: str, maxlen: int = 20) -> str:
    if not domain:
        return "—"
    return domain if len(domain) <= maxlen else domain[: maxlen - 1] + "…"


# ─── Endpoint ───────────────────────────────────────────────────────────

@router.get("/analytics/metrics")
async def get_analytics_metrics() -> Dict[str, Any]:
    """
    Aggregate reliability and performance metrics from MongoDB.

    Metrics returned:
      - noise              : total / filtered (404) / actionable (200/403)
      - precision          : TP / FP / rate derived from probe classifications
      - execution          : avg / p95 / targets-per-hour total_runtime
      - execution_trend    : last N pipeline scans (chronological)
      - stage_breakdown    : average per-stage seconds (stages 1-7)
      - funnel             : generated → actionable → exposed → sensitive
      - dataset            : counts and freshness info
    """
    try:
        db = get_db()

        # Fetch all pipeline + probe scan documents (projection trims big arrays)
        pipeline_projection = {
            "_id": 0,
            "domain": 1,
            "scanned_at": 1,
            "bucket_candidates": 1,
            "results": 1,
            "execution_metrics": 1,
            "buckets_analyzed": 1,
            "buckets_with_sensitive_files": 1,
            "riskScore": 1,
        }
        probe_projection = {
            "_id": 0,
            "domain": 1,
            "scanned_at": 1,
            "candidate_count": 1,
            "bucket_count": 1,
            "results": 1,
            "riskScore": 1,
        }

        pipeline_scans = await db["pipeline_scans"].find({}, pipeline_projection).sort("scanned_at", -1).to_list(length=500)
        probe_scans = await db["probe_scans"].find({}, probe_projection).sort("scanned_at", -1).to_list(length=500)

    except Exception as exc:
        logger.exception("Failed to read analytics source data: %s", exc)
        raise HTTPException(status_code=500, detail=f"Analytics query failed: {exc}") from exc

    total_scans = len(pipeline_scans) + len(probe_scans)

    # ── Noise Reduction ────────────────────────────────────────────────
    total_generated = 0
    total_generated += sum(len(s.get("bucket_candidates") or []) for s in pipeline_scans)
    total_generated += sum(int(s.get("candidate_count") or 0) for s in probe_scans)

    actionable = 0
    actionable += sum(len(s.get("results") or []) for s in pipeline_scans)
    actionable += sum(len(s.get("results") or []) for s in probe_scans)

    # Guard: if candidate arrays weren't captured but results are present,
    # assume actionable is a subset of whatever we did try — keeps the math sane.
    if total_generated < actionable:
        total_generated = actionable

    filtered_404 = max(0, total_generated - actionable)
    filter_pct = (filtered_404 / total_generated * 100.0) if total_generated else 0.0

    # ── Precision (derived from probe outcome classifications) ─────────
    # Saved results are already pre-filtered to HTTP 200/403, so the
    # denominator is "findings probe-engine deemed worth keeping".
    # True positives  = results that got a definitive classification
    #                   (EXPOSED or SECURE — real S3 behaviour observed)
    # False positives = results that remained BLIND / UNKNOWN
    tp = 0
    fp = 0
    sensitive_findings = 0
    for s in pipeline_scans + probe_scans:
        for r in s.get("results") or []:
            status = (r.get("status") or "").upper()
            if status in ("EXPOSED", "SECURE"):
                tp += 1
            elif status in ("BLIND", "UNKNOWN", ""):
                fp += 1
            else:
                tp += 1  # any other definitive label
            if r.get("has_sensitive_data"):
                sensitive_findings += 1
    validated = tp + fp
    precision_pct = (tp / validated * 100.0) if validated else 0.0

    # ── Execution Time (pipeline scans only) ───────────────────────────
    total_runtimes: List[float] = []
    stage_totals: Dict[str, List[float]] = {k: [] for k in STAGE_KEYS}
    for s in pipeline_scans:
        em = s.get("execution_metrics") or {}
        if em.get("total_runtime") is not None:
            try:
                total_runtimes.append(float(em["total_runtime"]))
            except (TypeError, ValueError):
                pass
        for k in STAGE_KEYS:
            v = em.get(k)
            if v is None:
                continue
            try:
                stage_totals[k].append(float(v))
            except (TypeError, ValueError):
                pass

    avg_runtime = float(mean(total_runtimes)) if total_runtimes else 0.0
    p95_runtime = _percentile(total_runtimes, 95.0) if total_runtimes else 0.0
    targets_per_hour = int(round(3600.0 / avg_runtime)) if avg_runtime > 0 else 0

    # Trend: last 10 pipeline scans chronological with non-null total_runtime
    trend_source = [s for s in pipeline_scans if (s.get("execution_metrics") or {}).get("total_runtime") is not None]
    trend_source = list(reversed(trend_source[:10]))
    execution_trend = [
        {
            "run": f"R-{idx + 1:02d}",
            "domain": _truncate_domain(s.get("domain") or "—"),
            "scanned_at": s.get("scanned_at"),
            "label": _short_label(s.get("scanned_at") or ""),
            "seconds": round(float((s.get("execution_metrics") or {}).get("total_runtime") or 0.0), 2),
        }
        for idx, s in enumerate(trend_source)
    ]

    # Stage breakdown: average seconds per stage
    stage_breakdown = [
        {
            "stage": STAGE_LABELS[k],
            "key": k,
            "seconds": round(float(mean(stage_totals[k])), 2) if stage_totals[k] else 0.0,
            "samples": len(stage_totals[k]),
            "fill": STAGE_COLORS[k],
        }
        for k in STAGE_KEYS
    ]

    # ── Funnel (generated → actionable → exposed → sensitive) ──────────
    exposed_count = 0
    for s in pipeline_scans + probe_scans:
        for r in s.get("results") or []:
            if (r.get("status") or "").upper() == "EXPOSED":
                exposed_count += 1

    funnel = [
        {"stage": "Generated", "value": total_generated, "color": "#3b82f6"},
        {"stage": "Actionable", "value": actionable, "color": "#8b5cf6"},
        {"stage": "Exposed", "value": exposed_count, "color": "#f59e0b"},
        {"stage": "Sensitive", "value": sensitive_findings, "color": "#10b981"},
    ]

    # ── Dataset freshness ──────────────────────────────────────────────
    latest_scanned_at: Optional[str] = None
    for s in pipeline_scans + probe_scans:
        ts = s.get("scanned_at")
        if ts and (latest_scanned_at is None or ts > latest_scanned_at):
            latest_scanned_at = ts

    return {
        "noise": {
            "total_generated": total_generated,
            "filtered_404": filtered_404,
            "actionable": actionable,
            "filter_pct": round(filter_pct, 2),
        },
        "precision": {
            "true_positives": tp,
            "false_positives": fp,
            "validated": validated,
            "precision_pct": round(precision_pct, 2),
            "sensitive_findings": sensitive_findings,
        },
        "execution": {
            "avg_seconds": round(avg_runtime, 2),
            "p95_seconds": round(p95_runtime, 2),
            "targets_per_hour": targets_per_hour,
            "samples": len(total_runtimes),
        },
        "execution_trend": execution_trend,
        "stage_breakdown": stage_breakdown,
        "funnel": funnel,
        "dataset": {
            "total_scans": total_scans,
            "pipeline_scans": len(pipeline_scans),
            "probe_scans": len(probe_scans),
            "latest_scanned_at": latest_scanned_at,
        },
    }
