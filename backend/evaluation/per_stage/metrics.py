"""Per-stage metric dataclasses and scoring functions.

Each stage of the 7-stage recon pipeline has a specific signal-to-noise
question; the scoring function for that stage knows how to compute its
per-stage TP/FP/TN/FN and domain-specific indicators (e.g., Cloudflare
bypass rate for Stage 2).

Stage IDs:
    1  dns_enum         — subdomain discovery
    2  origin_discovery — Cloudflare bypass / real-IP discovery
    3  passive_recon    — wildcard DNS + passive source aggregation
    4  fuzzing          — candidate generation
    5  dns_resolution   — CNAME / A-record hunting
    6  s3_probing       — HTTP-level bucket state probing
    7  ai_triage        — hybrid static + Gemini risk classification
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from typing import Dict, Iterable, List, Optional, Sequence, Set

from ..metrics.classification import ConfusionMatrix, wilson_interval


class StageId(int, Enum):
    DNS_ENUM = 1
    ORIGIN_DISCOVERY = 2
    PASSIVE_RECON = 3
    FUZZING = 4
    DNS_RESOLUTION = 5
    S3_PROBING = 6
    AI_TRIAGE = 7

    @property
    def slug(self) -> str:
        return {
            StageId.DNS_ENUM: "dns_enum",
            StageId.ORIGIN_DISCOVERY: "origin_discovery",
            StageId.PASSIVE_RECON: "passive_recon",
            StageId.FUZZING: "fuzzing",
            StageId.DNS_RESOLUTION: "dns_resolution",
            StageId.S3_PROBING: "s3_probing",
            StageId.AI_TRIAGE: "ai_triage",
        }[self]


@dataclass
class StageMetrics:
    """Generic per-stage record — persisted to ``pipeline_stage_metrics``."""

    stage_id: int
    stage_slug: str
    runtime_ms: float
    input_count: int = 0
    output_count: int = 0
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0
    error_count: int = 0
    extra: Dict[str, float] = field(default_factory=dict)
    recorded_at: datetime = field(default_factory=datetime.utcnow)

    @property
    def confusion(self) -> ConfusionMatrix:
        return ConfusionMatrix(tp=self.tp, fp=self.fp, tn=self.tn, fn=self.fn)

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def precision_ci(self) -> tuple:
        return wilson_interval(self.tp, self.tp + self.fp)[1:]

    @property
    def recall_ci(self) -> tuple:
        return wilson_interval(self.tp, self.tp + self.fn)[1:]

    def as_dict(self) -> dict:
        d = asdict(self)
        d["precision"] = self.precision
        d["recall"] = self.recall
        d["precision_ci_low"], d["precision_ci_high"] = self.precision_ci
        d["recall_ci_low"], d["recall_ci_high"] = self.recall_ci
        return d


@dataclass
class PipelineRunMetrics:
    """All per-stage metrics for one pipeline run against one target."""

    target: str
    run_id: str
    started_at: datetime
    finished_at: Optional[datetime] = None
    total_runtime_ms: float = 0.0
    stages: List[StageMetrics] = field(default_factory=list)
    ground_truth_dataset: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "target": self.target,
            "run_id": self.run_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "total_runtime_ms": self.total_runtime_ms,
            "stages": [s.as_dict() for s in self.stages],
            "ground_truth_dataset": self.ground_truth_dataset,
        }


# ── Stage-specific scoring ───────────────────────────────────────────────────

def _safe_set(x: Optional[Iterable[str]]) -> Set[str]:
    return set(x) if x else set()


def score_stage_1_dns_enum(
    found_subdomains: Iterable[str],
    known_subdomains: Iterable[str],
    runtime_ms: float,
) -> StageMetrics:
    """Discovery rate against a known-subdomains reference list."""
    found = _safe_set(found_subdomains)
    known = _safe_set(known_subdomains)
    tp = len(found & known)
    fn = len(known - found)
    fp = len(found - known)
    discovery_rate = (tp / len(known)) if known else 0.0
    return StageMetrics(
        stage_id=1, stage_slug="dns_enum", runtime_ms=runtime_ms,
        input_count=len(known), output_count=len(found),
        tp=tp, fp=fp, fn=fn,
        extra={"discovery_rate": discovery_rate},
    )


def score_stage_2_origin_discovery(
    bypass_attempts: int,
    bypass_successes: int,
    cloudflare_gated_targets: int,
    runtime_ms: float,
) -> StageMetrics:
    """Cloudflare-bypass success rate."""
    tp = bypass_successes
    fn = cloudflare_gated_targets - bypass_successes
    bypass_rate = (bypass_successes / bypass_attempts) if bypass_attempts else 0.0
    return StageMetrics(
        stage_id=2, stage_slug="origin_discovery", runtime_ms=runtime_ms,
        input_count=bypass_attempts, output_count=bypass_successes,
        tp=tp, fn=max(0, fn),
        extra={"bypass_rate": bypass_rate, "gated_count": cloudflare_gated_targets},
    )


def score_stage_3_passive_recon(
    wildcard_detections: int,
    true_wildcards: int,
    false_wildcards: int,
    runtime_ms: float,
) -> StageMetrics:
    """Wildcard DNS detection accuracy."""
    tp = true_wildcards
    fp = false_wildcards
    fn = max(0, wildcard_detections - true_wildcards)
    return StageMetrics(
        stage_id=3, stage_slug="passive_recon", runtime_ms=runtime_ms,
        input_count=wildcard_detections, output_count=tp,
        tp=tp, fp=fp, fn=fn,
    )


def score_stage_4_fuzzing(
    candidates_generated: int,
    candidates_that_hit: int,
    runtime_ms: float,
) -> StageMetrics:
    """Candidate-to-hit conversion rate."""
    hit_rate = (candidates_that_hit / candidates_generated) if candidates_generated else 0.0
    return StageMetrics(
        stage_id=4, stage_slug="fuzzing", runtime_ms=runtime_ms,
        input_count=candidates_generated, output_count=candidates_that_hit,
        tp=candidates_that_hit, fp=max(0, candidates_generated - candidates_that_hit),
        extra={"hit_rate": hit_rate},
    )


def score_stage_5_dns_resolution(
    cname_probes: int,
    cname_correct: int,
    cname_wrong: int,
    runtime_ms: float,
) -> StageMetrics:
    return StageMetrics(
        stage_id=5, stage_slug="dns_resolution", runtime_ms=runtime_ms,
        input_count=cname_probes, output_count=cname_correct + cname_wrong,
        tp=cname_correct, fp=cname_wrong,
        fn=max(0, cname_probes - (cname_correct + cname_wrong)),
    )


def score_stage_6_s3_probing(
    probes: int,
    exposed_true: int,
    exposed_false: int,
    forbidden_true: int,
    forbidden_false: int,
    not_found_true: int,
    runtime_ms: float,
) -> StageMetrics:
    """Signal-to-noise: exact counts per verdict class."""
    tp = exposed_true + forbidden_true
    fp = exposed_false + forbidden_false
    tn = not_found_true
    signal_fraction = (tp / probes) if probes else 0.0
    return StageMetrics(
        stage_id=6, stage_slug="s3_probing", runtime_ms=runtime_ms,
        input_count=probes, output_count=tp + fp,
        tp=tp, fp=fp, tn=tn,
        extra={
            "signal_fraction": signal_fraction,
            "exposed_true": exposed_true,
            "exposed_false": exposed_false,
            "forbidden_true": forbidden_true,
            "forbidden_false": forbidden_false,
            "not_found_true": not_found_true,
        },
    )


def score_stage_7_ai_triage(
    triaged: int,
    triage_tp: int,
    triage_fp: int,
    triage_fn_from_ai_audit: int,
    tokens_saved_ratio: float,
    runtime_ms: float,
) -> StageMetrics:
    """AI triage recall, measured by auditing a sample of filter-rejected cases."""
    return StageMetrics(
        stage_id=7, stage_slug="ai_triage", runtime_ms=runtime_ms,
        input_count=triaged, output_count=triage_tp + triage_fp,
        tp=triage_tp, fp=triage_fp, fn=triage_fn_from_ai_audit,
        extra={"tokens_saved_ratio": tokens_saved_ratio},
    )


# ── Generic entry point ──────────────────────────────────────────────────────

_STAGE_FUNCS = {
    1: score_stage_1_dns_enum,
    2: score_stage_2_origin_discovery,
    3: score_stage_3_passive_recon,
    4: score_stage_4_fuzzing,
    5: score_stage_5_dns_resolution,
    6: score_stage_6_s3_probing,
    7: score_stage_7_ai_triage,
}


def score_stage(stage_id: int, **kwargs) -> StageMetrics:
    """Dispatch to the stage-specific scorer by ID."""
    fn = _STAGE_FUNCS.get(stage_id)
    if fn is None:
        raise ValueError(f"Unknown stage_id: {stage_id}")
    return fn(**kwargs)


def score_pipeline_run(
    target: str,
    run_id: str,
    started_at: datetime,
    stage_payloads: Sequence[Dict],
    ground_truth_dataset: Optional[str] = None,
) -> PipelineRunMetrics:
    """Score an entire pipeline run from a sequence of per-stage payloads.

    ``stage_payloads`` is a list of dicts each containing ``stage_id`` and the
    kwargs needed by that stage's scorer.
    """
    stages = [score_stage(**p) for p in stage_payloads]
    total_ms = sum(s.runtime_ms for s in stages)
    return PipelineRunMetrics(
        target=target,
        run_id=run_id,
        started_at=started_at,
        finished_at=datetime.utcnow(),
        total_runtime_ms=total_ms,
        stages=stages,
        ground_truth_dataset=ground_truth_dataset,
    )
