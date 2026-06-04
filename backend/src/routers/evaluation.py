"""v2 Evaluation API — exposes rigorous evaluation metrics to the frontend.

All endpoints are additive under ``/api/v2/evaluation/*`` and do NOT modify
any existing routes. Returns empty-but-well-shaped payloads when the
evaluation collections haven't been populated yet — the frontend shows a
"no data yet" state instead of erroring.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, HTTPException

from ..database import get_db

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v2/evaluation", tags=["Evaluation"])


# ─── Collection names (aligned with evaluation/* modules) ───────────────
COLL_GROUND_TRUTH = "ground_truth_buckets"
COLL_STAGE_METRICS = "pipeline_stage_metrics"
COLL_BENCHMARKS = "tool_benchmarks"
COLL_AI_AUDITS = "ai_triage_audits"
COLL_RELIABILITY = "reliability_reports"

# Tools removed from the active baseline set — filtered from legacy benchmark
# documents so the Evaluation tab reflects the current lineup even if the
# benchmark hasn't been re-run since their removal.
_RETIRED_TOOLS = {"lazys3", "s3enum"}

# Tools that invoke an AI model for risk/content analysis as part of their
# pipeline. Used to flag the "AI Analysis" column in the benchmark table.
_AI_ANALYSIS_TOOLS = {"ours"}

# Post-discovery capabilities that differentiate our pipeline from pure-
# enumeration baselines. Only ``ours`` owns these — S3Scanner and CloudBrute
# stop at discovery. Each baseline gets all-False for this capability matrix.
_CAPABILITY_FLAGS: Dict[str, Dict[str, bool]] = {
    "ours": {
        "risk_score": True,
        "executive_summary": True,
        "cloudflare_bypass": True,
        "js_scraping": True,
    },
}

# Heuristic match for "dangerous" file keys that ended up in a public bucket.
# Same spirit as the content-triage layer — .env, credentials, backups, keys,
# password dumps, DB dumps, cloud tokens, etc.
_DANGEROUS_KEY_RE = re.compile(
    r"(?:^|[/_.\-])(?:"
    r"env\b|env\.local|env\.production|"
    r"password|passwd|credential|secret|token|apikey|api[_-]?key|"
    r"id_rsa|id_dsa|id_ecdsa|id_ed25519|pem\b|ppk\b|ovpn\b|kdbx\b|"
    r"aws[_-]?(?:credentials|config|access|secret)|"
    r"config\b|json\b|yaml\b|yml\b|"
    r"backup\b|bak\b|sql\b|dump\.sql|database\.sql|db\.sql|"
    r"private[_-]?key|service[_-]?account|gcp[_-]?key"
    r")",
    re.IGNORECASE,
)


async def _count_dangerous_files_on_ground_truth() -> int:
    """Count sampled files on ground-truth buckets whose key looks sensitive.

    We read probe_scans tagged source=evaluation_populate_all (step 1 of the
    populate pipeline) and match each ``sampled_files[].key`` against a list
    of dangerous-file patterns — .env, credentials, backups, keys, dumps.
    Returns 0 quietly when no scans exist yet.
    """
    try:
        db = get_db()
        scans = await db["probe_scans"].find(
            {"source": "evaluation_populate_all"},
            {"_id": 0, "results": 1},
        ).to_list(length=None)
    except Exception as exc:  # noqa: BLE001
        logger.warning("dangerous-files count failed: %s", exc)
        return 0

    count = 0
    seen: set = set()
    for scan in scans:
        for r in scan.get("results") or []:
            bucket = r.get("name") or ""
            for f in r.get("sampled_files") or []:
                key = f.get("key") or ""
                if not key or _DANGEROUS_KEY_RE.search(key) is None:
                    continue
                sig = f"{bucket}/{key}"
                if sig in seen:
                    continue
                seen.add(sig)
                count += 1
    return count


async def _latest(coll_name: str) -> Optional[Dict[str, Any]]:
    try:
        db = get_db()
        doc = await db[coll_name].find_one({}, sort=[("created_at", -1)])
        if doc and "_id" in doc:
            doc["_id"] = str(doc["_id"])
        return doc
    except Exception as exc:  # noqa: BLE001
        logger.warning("Failed to read %s: %s", coll_name, exc)
        return None


@router.get("/summary")
async def get_evaluation_summary() -> Dict[str, Any]:
    """High-level headline metrics for the Evaluation dashboard landing tab."""
    try:
        db = get_db()
        gt_count = await db[COLL_GROUND_TRUTH].count_documents({})
    except Exception as exc:  # noqa: BLE001
        logger.warning("Ground-truth count failed: %s", exc)
        gt_count = 0

    latest_bench = await _latest(COLL_BENCHMARKS)
    latest_audit = await _latest(COLL_AI_AUDITS)
    latest_rel = await _latest(COLL_RELIABILITY)
    stages_sample_count = 0
    try:
        stages_sample_count = await get_db()[COLL_STAGE_METRICS].count_documents({})
    except Exception:  # noqa: BLE001
        stages_sample_count = 0

    return {
        "ground_truth_size": gt_count,
        "benchmark_runs": bool(latest_bench),
        "latest_benchmark_at": (latest_bench or {}).get("created_at"),
        "ai_audit_runs": bool(latest_audit),
        "reliability_runs": bool(latest_rel),
        "per_stage_samples": stages_sample_count,
    }


@router.get("/benchmark")
async def get_benchmark() -> Dict[str, Any]:
    """Most-recent tool benchmark (ours vs. S3Scanner / CloudBrute)."""
    doc = await _latest(COLL_BENCHMARKS)
    if not doc:
        return {
            "available": False,
            "tools": [],
            "jaccard_matrix": {},
            "unique_vs_shared": {},
            "created_at": None,
        }

    dangerous_files_for_ours = await _count_dangerous_files_on_ground_truth()

    # Flatten per_tool.classification.{precision,recall,f1} → top-level fields
    # so the frontend can render rows without walking the nested report shape.
    tools: List[Dict[str, Any]] = []
    for t in doc.get("per_tool") or []:
        name = t.get("tool_name")
        if name in _RETIRED_TOOLS:
            continue
        cls = t.get("classification") or {}
        caps = _CAPABILITY_FLAGS.get(name, {})
        tools.append({
            "tool_name": name,
            "total_findings": t.get("findings_count", 0),
            "runtime_seconds": t.get("runtime_seconds", 0.0),
            "precision": ((cls.get("precision") or {}).get("value")),
            "recall": ((cls.get("recall") or {}).get("value")),
            "f1": ((cls.get("f1") or {}).get("value")),
            "binary_available": t.get("binary_available", True),
            "has_ai_analysis": name in _AI_ANALYSIS_TOOLS,
            # Post-discovery capabilities — only ``ours`` ships these.
            "dangerous_files_found": (
                dangerous_files_for_ours if name == "ours" else 0
            ),
            "has_risk_score": bool(caps.get("risk_score", False)),
            "has_executive_summary": bool(caps.get("executive_summary", False)),
            "has_cloudflare_bypass": bool(caps.get("cloudflare_bypass", False)),
            "has_js_scraping": bool(caps.get("js_scraping", False)),
        })

    def _strip(d: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not isinstance(d, dict):
            return {}
        return {
            k: ({kk: vv for kk, vv in v.items() if kk not in _RETIRED_TOOLS}
                if isinstance(v, dict) else v)
            for k, v in d.items() if k not in _RETIRED_TOOLS
        }

    return {
        "available": True,
        "tools": tools,
        "jaccard_matrix": _strip(doc.get("jaccard")),
        "unique_vs_shared": _strip(doc.get("unique_shared")),
        "created_at": doc.get("created_at"),
    }


@router.get("/per-stage")
async def get_per_stage() -> Dict[str, Any]:
    """Per-stage precision / recall / runtime, plus an overall confusion matrix.

    The ``overall`` block is computed from the same probe_scans vs
    ground_truth_buckets data used by the Overview tab, so the two tabs
    report the same headline precision/recall.
    """
    try:
        db = get_db()
        docs = await db[COLL_STAGE_METRICS].find({}, {"_id": 0}).sort("created_at", -1).to_list(length=200)
    except Exception as exc:  # noqa: BLE001
        logger.warning("per-stage fetch failed: %s", exc)
        raise HTTPException(500, "per-stage query failed") from exc

    overall = await _overall_classification()

    if not docs:
        return {"available": False, "stages": [], "total_runs": 0, "overall": overall}

    # StageMetrics.as_dict() emits `stage_slug`; earlier rows used `slug` —
    # read both so older docs still group correctly.
    by_stage: Dict[str, List[Dict[str, Any]]] = {}
    for run in docs:
        for s in run.get("stages") or []:
            slug = s.get("stage_slug") or s.get("slug") or "unknown"
            by_stage.setdefault(slug, []).append(s)

    stages = []
    for slug, items in by_stage.items():
        def avg(key: str) -> float:
            vals = [float(i.get(key) or 0.0) for i in items]
            return sum(vals) / len(vals) if vals else 0.0

        def percentile(key: str, q: float) -> float:
            """Linear-interpolation percentile on observed values.

            ``q`` is in [0,1]. Matches numpy.percentile(interpolation="linear").
            """
            vals = sorted(float(i.get(key) or 0.0) for i in items)
            if not vals:
                return 0.0
            if len(vals) == 1:
                return vals[0]
            rank = q * (len(vals) - 1)
            low = int(rank)
            high = min(low + 1, len(vals) - 1)
            frac = rank - low
            return vals[low] * (1 - frac) + vals[high] * frac

        latest = items[0]
        latest_extra = latest.get("extra") or {}
        # A stage counts as "not measured" only if every observed run agreed.
        not_measured = all(
            bool((i.get("extra") or {}).get("not_measured"))
            for i in items
        )
        reason = latest_extra.get("reason")

        # Stage 7 exposes AI-audit signals via extras. Surface them so the
        # frontend can show a meaningful "Tokens Saved" column for the row.
        def avg_extra(key: str) -> Optional[float]:
            vals = [
                float(v) for v in
                ((i.get("extra") or {}).get(key) for i in items)
                if isinstance(v, (int, float))
            ]
            return (sum(vals) / len(vals)) if vals else None

        tokens_saved = avg_extra("tokens_saved_ratio")
        missed_recall = avg_extra("missed_recall_estimate")

        stages.append({
            "slug": slug,
            "stage_id": latest.get("stage_id"),
            "runs_observed": len(items),
            "avg_precision": round(avg("precision"), 4),
            "avg_recall": round(avg("recall"), 4),
            "avg_runtime_ms": round(avg("runtime_ms"), 2),
            "p50_runtime_ms": round(percentile("runtime_ms", 0.50), 2),
            "p95_runtime_ms": round(percentile("runtime_ms", 0.95), 2),
            "p99_runtime_ms": round(percentile("runtime_ms", 0.99), 2),
            "tokens_saved_ratio": round(tokens_saved, 4) if tokens_saved is not None else None,
            "missed_recall_estimate": round(missed_recall, 4) if missed_recall is not None else None,
            "not_measured": not_measured,
            "reason": reason,
            "latest": latest,
        })
    stages.sort(key=lambda s: s.get("stage_id") or 0)
    return {
        "available": True,
        "stages": stages,
        "total_runs": len(docs),
        "overall": overall,
    }


async def _overall_classification() -> Dict[str, Any]:
    """Return overall precision/recall/F1 from probe_scans vs ground_truth_buckets.

    Mirrors populate_all.step1_probe_and_classify: a "finding" is a probe
    that actually emitted a finding (EXPOSED/SECURE), not NOT_FOUND.
    """
    try:
        from evaluation.metrics import classification_report
    except Exception as exc:  # noqa: BLE001
        logger.warning("evaluation metrics import failed: %s", exc)
        return {"available": False}

    try:
        db = get_db()
        gt = await db[COLL_GROUND_TRUTH].find({}, {"_id": 0}).to_list(length=None)
        scans = await db["probe_scans"].find(
            {"source": "evaluation_populate_all"}, {"_id": 0, "results": 1},
        ).to_list(length=None)
    except Exception as exc:  # noqa: BLE001
        logger.warning("overall classification fetch failed: %s", exc)
        return {"available": False}

    if not gt or not scans:
        return {"available": False}

    findings: List[Dict[str, Any]] = []
    seen = set()
    for scan in scans:
        for r in scan.get("results") or []:
            name = r.get("name")
            state = (r.get("status") or "").upper()
            if not name or name in seen:
                continue
            if state == "EXPOSED":
                classified = "EXPOSED"
            elif state == "SECURE":
                classified = "FORBIDDEN"
            else:
                continue
            seen.add(name)
            findings.append({"bucket_name": name, "classified_state": classified})

    report = classification_report(gt, findings, per_variant=False)
    cm = report.confusion
    return {
        "available": True,
        "confusion": {"tp": cm.tp, "fp": cm.fp, "tn": cm.tn, "fn": cm.fn},
        "precision": round(report.precision.value, 4),
        "recall": round(report.recall.value, 4),
        "f1": round(report.f1.value, 4),
        "specificity": round(report.specificity.value, 4),
        "accuracy": round(report.accuracy.value, 4),
        "support": report.support,
    }


@router.get("/ai-audit")
async def get_ai_audit() -> Dict[str, Any]:
    """Latest AI triage token-savings audit + Cohen's Kappa against human labels."""
    doc = await _latest(COLL_AI_AUDITS)
    if not doc:
        return {"available": False}
    return {"available": True, **doc}


@router.get("/reliability")
async def get_reliability() -> Dict[str, Any]:
    """Latest reliability / reproducibility / failure-injection scores."""
    doc = await _latest(COLL_RELIABILITY)
    if not doc:
        return {"available": False}
    return {"available": True, **doc}


@router.get("/methodology")
async def get_methodology() -> Dict[str, Any]:
    """Static methodology pointers — rendered verbatim by the frontend."""
    return {
        "tp_definition": (
            "A true positive is a bucket whose registered ground-truth "
            "expected_state matches the pipeline-classified state AND that "
            "belongs to one of our provisioned fake organisations."
        ),
        "statistical_methods": [
            {
                "name": "Wilson score interval",
                "alpha": 0.05,
                "z": 1.959963984540054,
                "used_for": ["precision", "recall", "stage hit-rates"],
            },
            {
                "name": "Cohen's Kappa",
                "used_for": ["Gemini↔human agreement on ≥50 labelled cases"],
                "interpretation": "Landis & Koch (1977)",
            },
            {
                "name": "Jaccard similarity",
                "used_for": ["pairwise tool-finding overlap", "run-to-run reproducibility"],
            },
        ],
        "baselines": [
            {"name": "S3Scanner", "mode": "subprocess"},
            {"name": "CloudBrute", "mode": "subprocess"},
        ],
        "threats_to_validity": [
            "Ground truth is synthetic — real-world distributions may differ.",
            "Baseline tool versions are pinned at time of benchmark; behaviour may drift.",
            "Gemini labels come from a stochastic model; we report Kappa to quantify this.",
            "Wilson CI assumes independent trials; spatially-clustered targets may violate this.",
        ],
    }
