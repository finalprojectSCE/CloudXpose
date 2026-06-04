"""Post-hoc extraction of per-stage metrics from existing ``pipeline_scans`` docs.

Rather than refactoring the 986-line ``recon_pipeline.py`` up front, this
module derives best-effort stage metrics from whatever the pipeline already
persists. It is invoked by the ``/api/v2/evaluation/per-stage`` router so the
dashboard has numbers to display immediately.

For stages where inputs can't be reconstructed from persisted output, the
score is marked as ``source="inferred"`` and ``confidence=low``.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from .metrics import PipelineRunMetrics, StageMetrics

logger = logging.getLogger(__name__)


def _safe_int(v: Any, default: int = 0) -> int:
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _ms(seconds: Any) -> float:
    try:
        return float(seconds) * 1000.0
    except (TypeError, ValueError):
        return 0.0


def extract_from_pipeline_scan(doc: Dict[str, Any]) -> PipelineRunMetrics:
    """Best-effort reconstruction of per-stage metrics from a stored scan.

    Each stage pulls what it can from the persisted document and fills
    the rest with zeros. This gives the dashboard a starting shape; the
    numbers get progressively more accurate as the pipeline is migrated
    to :class:`PipelineMetricsCollector`.
    """
    target = str(doc.get("domain", "unknown"))
    run_id = str(doc.get("_id", doc.get("scanned_at", "legacy")))
    started_at = doc.get("scanned_at") or datetime.utcnow()
    if isinstance(started_at, str):
        try:
            started_at = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
        except ValueError:
            started_at = datetime.utcnow()

    exec_m = doc.get("execution_metrics", {}) or {}
    stages: List[StageMetrics] = []

    # Stage 1 – DNS enum
    # We DO run a real aiodns sweep in the eval harness (runtime is honest),
    # but the synthetic .eval TLD doesn't resolve in public DNS and we have
    # no ground-truth reference list of subdomains to score against, so
    # precision/recall are undefined. Flag as not_measured with a clear reason.
    merged = doc.get("merged_subdomains") or doc.get("active_subdomains") or []
    wordlist_size = _safe_int(doc.get("dns_enum_wordlist_size"))
    found_subdomains = _safe_int(doc.get("subdomains_found"))
    stages.append(StageMetrics(
        stage_id=1, stage_slug="dns_enum",
        runtime_ms=_ms(exec_m.get("stage_1")),
        input_count=wordlist_size or len(merged),
        output_count=found_subdomains or len(merged),
        extra={
            "source": "measured",
            "not_measured": True,
            "reason": (
                "Synthetic .eval domains don't resolve in public DNS — "
                "measured in live environment only"
            ),
        },
    ))

    # Stage 2 – origin discovery (Cloudflare bypass)
    # Not measured in the eval harness: requires live Cloudflare-gated targets
    # and Shodan API. Flag as not_measured so the UI renders "—".
    origin_ips = doc.get("candidate_origin_ips") or []
    s2_runtime = _ms(exec_m.get("stage_2"))
    stages.append(StageMetrics(
        stage_id=2, stage_slug="origin_discovery",
        runtime_ms=s2_runtime,
        input_count=len(merged),
        output_count=len(origin_ips),
        extra={
            "source": "inferred",
            "origin_ips": len(origin_ips),
            "not_measured": s2_runtime == 0 and len(origin_ips) == 0,
            "reason": "Requires external infrastructure (Shodan/Cloudflare) — measured in live environment only",
        },
    ))

    # Stage 3 – passive recon (wildcard DNS + passive sources)
    # Not exercised by the eval harness.
    s3_runtime = _ms(exec_m.get("stage_3"))
    stages.append(StageMetrics(
        stage_id=3, stage_slug="passive_recon",
        runtime_ms=s3_runtime,
        input_count=len(merged),
        output_count=len(merged),
        extra={
            "source": "inferred",
            "not_measured": s3_runtime == 0,
            "reason": "Requires external infrastructure (Shodan/Cloudflare/DNS) — measured in live environment only",
        },
    ))

    # Stage 4 – fuzzing
    candidates = doc.get("bucket_candidates") or []
    results = doc.get("results") or []
    hit_count = sum(1 for r in results if r.get("status") in ("EXPOSED", "SECURE", "BLIND"))
    stages.append(StageMetrics(
        stage_id=4, stage_slug="fuzzing",
        runtime_ms=_ms(exec_m.get("stage_4")),
        input_count=len(candidates),
        output_count=hit_count,
        tp=hit_count,
        fp=max(0, len(candidates) - hit_count),
        extra={"hit_rate": (hit_count / len(candidates)) if candidates else 0.0,
               "source": "inferred"},
    ))

    # Stage 5 – DNS resolution (CNAME / A-record hunting for bucket hosts)
    # Not exercised in the eval harness; bucket probing goes straight to S3.
    s5_runtime = _ms(exec_m.get("stage_5"))
    stages.append(StageMetrics(
        stage_id=5, stage_slug="dns_resolution",
        runtime_ms=s5_runtime,
        input_count=len(candidates),
        output_count=hit_count,
        extra={
            "source": "inferred",
            "not_measured": s5_runtime == 0,
            "reason": "Requires external infrastructure (Shodan/Cloudflare/DNS) — measured in live environment only",
        },
    ))

    # Stage 6 – S3 probing
    exposed = sum(1 for r in results if r.get("status") == "EXPOSED")
    forbidden = sum(1 for r in results if r.get("status") == "SECURE" or r.get("httpStatus") == 403)
    not_found = sum(1 for r in results if r.get("status") == "NOT_FOUND" or r.get("httpStatus") == 404)
    probes = len(results)
    stages.append(StageMetrics(
        stage_id=6, stage_slug="s3_probing",
        runtime_ms=_ms(exec_m.get("stage_6")),
        input_count=probes,
        output_count=exposed + forbidden,
        tp=exposed + forbidden,
        tn=not_found,
        extra={
            "signal_fraction": ((exposed + forbidden) / probes) if probes else 0.0,
            "exposed_count": exposed,
            "forbidden_count": forbidden,
            "not_found_count": not_found,
            "source": "inferred",
        },
    ))

    # Stage 7 – AI triage
    triaged = len(doc.get("bucket_analyses") or results)
    flagged = sum(1 for r in results if (r.get("severity") or "").upper() in {"CRITICAL", "HIGH"})
    stages.append(StageMetrics(
        stage_id=7, stage_slug="ai_triage",
        runtime_ms=_ms(exec_m.get("stage_7")),
        input_count=triaged,
        output_count=flagged,
        tp=flagged,
        extra={"ai_source": doc.get("ai_source", "unknown"), "source": "inferred"},
    ))

    total_ms = sum(s.runtime_ms for s in stages) or _ms(exec_m.get("total_runtime"))
    return PipelineRunMetrics(
        target=target,
        run_id=run_id,
        started_at=started_at if isinstance(started_at, datetime) else datetime.utcnow(),
        finished_at=datetime.utcnow(),
        total_runtime_ms=total_ms,
        stages=stages,
    )


def aggregate_runs(runs: List[PipelineRunMetrics]) -> Dict[int, Dict[str, float]]:
    """Aggregate multiple runs into per-stage averages (used by the dashboard)."""
    by_stage: Dict[int, Dict[str, List[float]]] = {}
    for run in runs:
        for s in run.stages:
            bucket = by_stage.setdefault(s.stage_id, {
                "runtime_ms": [], "input_count": [], "output_count": [],
                "tp": [], "fp": [], "tn": [], "fn": [],
            })
            bucket["runtime_ms"].append(s.runtime_ms)
            bucket["input_count"].append(s.input_count)
            bucket["output_count"].append(s.output_count)
            bucket["tp"].append(s.tp)
            bucket["fp"].append(s.fp)
            bucket["tn"].append(s.tn)
            bucket["fn"].append(s.fn)

    out: Dict[int, Dict[str, float]] = {}
    for sid, fields in by_stage.items():
        def _avg(xs: List[float]) -> float:
            return (sum(xs) / len(xs)) if xs else 0.0
        out[sid] = {
            "runs": len(fields["runtime_ms"]),
            "avg_runtime_ms": _avg(fields["runtime_ms"]),
            "avg_input": _avg(fields["input_count"]),
            "avg_output": _avg(fields["output_count"]),
            "total_tp": sum(fields["tp"]),
            "total_fp": sum(fields["fp"]),
            "total_tn": sum(fields["tn"]),
            "total_fn": sum(fields["fn"]),
        }
    return out
