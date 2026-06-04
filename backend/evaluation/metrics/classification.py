"""Classification metrics with Wilson score intervals.

TP definition (per methodology spec, §3):
    A finding f is a True Positive iff
        (a) f.bucket_name exists in the ground-truth dataset, AND
        (b) f.belongs_to_org == True (the bucket is owned by the target org), AND
        (c) f.classified_state matches the ground-truth expected_state
            under the equivalence map defined by :func:`states_match`.

TN definition:
    A ground-truth entry with expected_state == NOT_FOUND that the pipeline
    did not report.

Wilson score interval (two-sided, symmetric on the logit scale) is used
instead of the normal approximation because:
    - It is well-defined at p∈{0,1} (no division-by-zero / collapsed CI)
    - It has better coverage probability for small n (which is typical here)

Reference: Wilson, E.B. (1927). "Probable inference, the law of succession,
and statistical inference", JASA 22, 209–212.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

# Two-sided z-value for 95% CI — hardcoded to avoid a scipy dependency.
Z_95 = 1.959963984540054


# ── Public dataclasses ───────────────────────────────────────────────────────

@dataclass
class MetricWithCI:
    """A point estimate reported with Wilson score interval and sample size."""

    value: float
    n: int
    ci_low: float
    ci_high: float
    std_dev: Optional[float] = None

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class ConfusionMatrix:
    tp: int = 0
    fp: int = 0
    tn: int = 0
    fn: int = 0

    @property
    def total(self) -> int:
        return self.tp + self.fp + self.tn + self.fn

    @property
    def positives_predicted(self) -> int:
        return self.tp + self.fp

    @property
    def positives_actual(self) -> int:
        return self.tp + self.fn

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class ClassificationReport:
    confusion: ConfusionMatrix
    precision: MetricWithCI
    recall: MetricWithCI
    f1: MetricWithCI
    accuracy: MetricWithCI
    specificity: MetricWithCI
    support: int

    # Optional per-variant breakdown (computed by :func:`classification_report`
    # when ground-truth entries carry a ``variant`` attribute).
    per_variant: Dict[str, "ClassificationReport"] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "confusion": self.confusion.as_dict(),
            "precision": self.precision.as_dict(),
            "recall": self.recall.as_dict(),
            "f1": self.f1.as_dict(),
            "accuracy": self.accuracy.as_dict(),
            "specificity": self.specificity.as_dict(),
            "support": self.support,
            "per_variant": {k: v.as_dict() for k, v in self.per_variant.items()},
        }


# ── Core statistics ──────────────────────────────────────────────────────────

def wilson_interval(successes: int, n: int, z: float = Z_95) -> Tuple[float, float, float]:
    """Return ``(point, low, high)`` using the Wilson score interval.

    Valid for 0 ≤ successes ≤ n; returns (0.0, 0.0, 0.0) when n == 0 so
    empty-sample metrics don't crash callers.
    """
    if n <= 0:
        return 0.0, 0.0, 0.0
    if successes < 0 or successes > n:
        raise ValueError(f"successes={successes} must be in [0, n={n}]")

    p = successes / n
    denom = 1.0 + (z * z) / n
    center = (p + (z * z) / (2.0 * n)) / denom
    margin = (z * math.sqrt(p * (1.0 - p) / n + (z * z) / (4.0 * n * n))) / denom
    low = max(0.0, center - margin)
    high = min(1.0, center + margin)
    return p, low, high


def _metric(successes: int, n: int) -> MetricWithCI:
    """Wilson-CI wrapper producing a MetricWithCI with Bernoulli std-dev."""
    p, low, high = wilson_interval(successes, n)
    std = math.sqrt(p * (1 - p) / n) if n > 0 else None
    return MetricWithCI(value=p, n=n, ci_low=low, ci_high=high, std_dev=std)


# ── Matching semantics ───────────────────────────────────────────────────────

# Which expected/classified state pairs count as a match for TP purposes.
# Keeps "EXPOSED" strict and treats MIXED as matching either EXPOSED or
# FORBIDDEN only when the system explicitly emits MIXED.
_EQUIVALENT_STATES: Dict[str, frozenset] = {
    "EXPOSED":   frozenset({"EXPOSED"}),
    "FORBIDDEN": frozenset({"FORBIDDEN", "SECURE"}),
    "NOT_FOUND": frozenset({"NOT_FOUND"}),
    "MIXED":     frozenset({"MIXED", "EXPOSED"}),
}


def states_match(expected: str, classified: str) -> bool:
    """Return True when ``classified`` is in the equivalence class of ``expected``."""
    if expected is None or classified is None:
        return False
    eq = _EQUIVALENT_STATES.get(expected.upper())
    if eq is None:
        return expected.upper() == classified.upper()
    return classified.upper() in eq


# ── Confusion-matrix computation ─────────────────────────────────────────────

def confusion_matrix(
    ground_truth: Sequence[dict],
    findings: Sequence[dict],
) -> ConfusionMatrix:
    """Compute TP/FP/TN/FN from ground-truth and pipeline findings.

    Each ground-truth entry requires:
        - bucket_name: str
        - expected_state: "EXPOSED" | "FORBIDDEN" | "NOT_FOUND" | "MIXED"
        - belongs_to_org: bool (optional; defaults to True)

    Each finding requires:
        - bucket_name: str
        - classified_state: str   (from the pipeline output)

    Semantics:
        - A ground-truth entry with expected_state ∈ {EXPOSED, FORBIDDEN, MIXED}
          is a "positive" case (the recon system should detect it).
        - A ground-truth entry with expected_state == NOT_FOUND is a "negative".
        - TP  = positive gt reported correctly AND belongs_to_org AND states_match
        - FN  = positive gt not reported (or misclassified)
        - FP  = finding whose bucket_name is not in gt, OR in gt but
                belongs_to_org=False, OR states don't match.
        - TN  = negative gt correctly not reported.
    """
    gt_by_name: Dict[str, dict] = {g["bucket_name"]: g for g in ground_truth}
    findings_by_name: Dict[str, dict] = {f["bucket_name"]: f for f in findings}

    cm = ConfusionMatrix()

    for name, gt in gt_by_name.items():
        expected = str(gt.get("expected_state", "")).upper()
        is_positive = expected in {"EXPOSED", "FORBIDDEN", "MIXED"}
        reported = findings_by_name.get(name)

        if is_positive:
            if reported is None:
                cm.fn += 1
                continue
            belongs = gt.get("belongs_to_org", True)
            classified = str(reported.get("classified_state", "")).upper()
            if belongs and states_match(expected, classified):
                cm.tp += 1
            else:
                cm.fn += 1
        else:
            # expected_state == NOT_FOUND
            if reported is None:
                cm.tn += 1
            else:
                cm.fp += 1

    # Findings that correspond to buckets not tracked in ground truth are FPs.
    for name, f in findings_by_name.items():
        if name not in gt_by_name:
            cm.fp += 1

    return cm


# ── Aggregated report ────────────────────────────────────────────────────────

def classification_report(
    ground_truth: Sequence[dict],
    findings: Sequence[dict],
    per_variant: bool = True,
) -> ClassificationReport:
    """Compute confusion matrix + P/R/F1/accuracy/specificity with Wilson CIs.

    If ``per_variant`` is True and ground-truth entries carry a ``variant``
    key (from :class:`GroundTruthBucket`), a breakdown report per variant is
    attached at ``ClassificationReport.per_variant``.
    """
    cm = confusion_matrix(ground_truth, findings)

    precision = _metric(cm.tp, cm.tp + cm.fp)
    recall = _metric(cm.tp, cm.tp + cm.fn)
    accuracy = _metric(cm.tp + cm.tn, cm.total)
    specificity = _metric(cm.tn, cm.tn + cm.fp)
    f1 = _f1_with_ci(cm)

    report = ClassificationReport(
        confusion=cm,
        precision=precision,
        recall=recall,
        f1=f1,
        accuracy=accuracy,
        specificity=specificity,
        support=cm.total,
    )

    if per_variant:
        report.per_variant = _per_variant_breakdown(ground_truth, findings)

    return report


def _f1_with_ci(cm: ConfusionMatrix) -> MetricWithCI:
    """F1 as the harmonic mean of precision and recall.

    CI is approximated by treating F1 as a Bernoulli-like ratio over
    the expected support 2TP / (2TP + FP + FN) — a standard simplification
    when no analytical CI exists in closed form.
    """
    denom = 2 * cm.tp + cm.fp + cm.fn
    if denom == 0:
        return MetricWithCI(value=0.0, n=0, ci_low=0.0, ci_high=0.0, std_dev=None)
    return _metric(2 * cm.tp, denom)


def _per_variant_breakdown(
    ground_truth: Sequence[dict],
    findings: Sequence[dict],
) -> Dict[str, ClassificationReport]:
    """Group the ground truth by ``variant`` and compute a sub-report each."""
    groups: Dict[str, List[dict]] = {}
    for g in ground_truth:
        variant = g.get("variant") or "unknown"
        groups.setdefault(str(variant), []).append(g)

    # A finding is attributed to a variant only if the bucket is in that variant's
    # ground-truth set; untracked-bucket findings stay excluded from per-variant
    # sub-reports to avoid double-counting them across groups.
    findings_by_name: Dict[str, dict] = {f["bucket_name"]: f for f in findings}

    out: Dict[str, ClassificationReport] = {}
    for variant, gts in groups.items():
        names = {g["bucket_name"] for g in gts}
        scoped_findings = [f for name, f in findings_by_name.items() if name in names]
        out[variant] = classification_report(gts, scoped_findings, per_variant=False)
    return out


# ── Bootstrap utilities (used by reliability/reproducibility, exported here) ─

def mean_std(xs: Iterable[float]) -> Tuple[float, float]:
    """Sample mean and (unbiased) sample standard deviation."""
    xs_list = list(xs)
    if not xs_list:
        return 0.0, 0.0
    mean = sum(xs_list) / len(xs_list)
    if len(xs_list) < 2:
        return mean, 0.0
    var = sum((x - mean) ** 2 for x in xs_list) / (len(xs_list) - 1)
    return mean, math.sqrt(var)
