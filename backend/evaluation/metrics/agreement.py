"""Inter-rater and inter-tool agreement metrics.

Includes:
  - Cohen's Kappa (two raters, categorical labels)
  - Jaccard similarity (set overlap)
  - Pairwise Jaccard matrix (used by the baseline-comparison report)
  - McNemar's test (paired nominal comparison of two detectors)
"""

from __future__ import annotations

import math
from dataclasses import dataclass, asdict
from typing import Dict, Iterable, List, Sequence, Set, Tuple


@dataclass
class KappaResult:
    kappa: float
    observed_agreement: float
    expected_agreement: float
    n: int
    categories: List[str]

    def as_dict(self) -> dict:
        return asdict(self)


def cohens_kappa(labels_a: Sequence[str], labels_b: Sequence[str]) -> KappaResult:
    """Cohen's Kappa for two raters over the same N items.

    Interpretation (Landis & Koch, 1977):
        <0.00  = poor, 0.00–0.20 = slight, 0.21–0.40 = fair,
        0.41–0.60 = moderate, 0.61–0.80 = substantial, 0.81–1.00 = almost perfect.
    """
    if len(labels_a) != len(labels_b):
        raise ValueError("labels_a and labels_b must have equal length")
    n = len(labels_a)
    if n == 0:
        return KappaResult(kappa=0.0, observed_agreement=0.0, expected_agreement=0.0, n=0, categories=[])

    categories = sorted(set(labels_a) | set(labels_b))

    # observed agreement
    observed = sum(1 for a, b in zip(labels_a, labels_b) if a == b) / n

    # expected agreement under independence
    count_a: Dict[str, int] = {c: 0 for c in categories}
    count_b: Dict[str, int] = {c: 0 for c in categories}
    for a, b in zip(labels_a, labels_b):
        count_a[a] += 1
        count_b[b] += 1
    expected = sum((count_a[c] / n) * (count_b[c] / n) for c in categories)

    if expected >= 1.0:
        # All-one-category edge case; kappa is undefined — report 0.
        kappa = 0.0
    else:
        kappa = (observed - expected) / (1.0 - expected)

    return KappaResult(
        kappa=kappa,
        observed_agreement=observed,
        expected_agreement=expected,
        n=n,
        categories=categories,
    )


def jaccard_similarity(a: Iterable[str], b: Iterable[str]) -> float:
    """|A ∩ B| / |A ∪ B|.  Returns 1.0 when both sets are empty (convention)."""
    set_a = set(a)
    set_b = set(b)
    if not set_a and not set_b:
        return 1.0
    return len(set_a & set_b) / len(set_a | set_b)


def jaccard_matrix(finding_sets: Dict[str, Iterable[str]]) -> Dict[str, Dict[str, float]]:
    """Pairwise Jaccard similarity between named finding sets.

    Args:
        finding_sets: e.g. {"ours": ["a","b"], "s3scanner": ["a","c"]}.

    Returns:
        Nested dict ``{tool_i: {tool_j: jaccard_ij}}``.
    """
    tools = list(finding_sets.keys())
    materialized = {t: set(finding_sets[t]) for t in tools}
    out: Dict[str, Dict[str, float]] = {}
    for t in tools:
        out[t] = {}
        for u in tools:
            out[t][u] = jaccard_similarity(materialized[t], materialized[u])
    return out


@dataclass
class McNemarResult:
    """2x2 contingency of two binary detectors on the same N items.

    Cell meaning (rows = detector A, cols = detector B):
        b00 — both missed        b01 — only B detected
        b10 — only A detected    b11 — both detected

    McNemar's χ² tests whether the *disagreement* cells (b10 vs b01) are
    symmetric. The continuity-corrected form (χ² = (|b10-b01|-1)² / (b10+b01))
    is used because the discordant counts are typically small. If
    b10 + b01 < 25, the two-sided exact binomial p-value is reported instead.
    """

    n: int
    both_found: int
    only_a: int
    only_b: int
    neither: int
    statistic: float
    p_value: float
    method: str  # "chi2_continuity" | "binomial_exact"

    def as_dict(self) -> dict:
        return asdict(self)


def _chi2_sf_df1(x: float) -> float:
    """Survival function of χ² with df=1 — equal to erfc(sqrt(x/2))."""
    if x <= 0.0:
        return 1.0
    return math.erfc(math.sqrt(x / 2.0))


def _binom_two_sided_pvalue(k: int, n: int, p: float = 0.5) -> float:
    """Two-sided exact binomial test p-value (for small discordant counts)."""
    if n <= 0:
        return 1.0
    # Probability of outcomes at least as extreme as k under H0=0.5
    # Two-sided: sum probabilities where P[X=i] <= P[X=k].
    def _binom_pmf(i: int) -> float:
        return math.comb(n, i) * (p ** i) * ((1 - p) ** (n - i))
    p_k = _binom_pmf(k)
    total = 0.0
    for i in range(n + 1):
        if _binom_pmf(i) <= p_k + 1e-15:
            total += _binom_pmf(i)
    return min(1.0, total)


def mcnemar_test(
    findings_a: Iterable[str],
    findings_b: Iterable[str],
    universe: Iterable[str],
) -> McNemarResult:
    """Paired comparison of two detectors on a shared item universe.

    Args:
        findings_a: bucket names detected by detector A (e.g. "ours").
        findings_b: bucket names detected by detector B (e.g. "s3scanner").
        universe: all N items both detectors were given a chance on —
            typically the ground-truth bucket names.

    Uses continuity-corrected χ² (df=1) when the discordant total ≥ 25,
    otherwise falls back to the two-sided exact binomial test. The
    p-value is what the reader quotes ("p < 0.05 ⇒ detectors differ
    significantly on this target set").
    """
    u: Set[str] = set(universe)
    a: Set[str] = set(findings_a) & u
    b: Set[str] = set(findings_b) & u

    both = len(a & b)
    only_a = len(a - b)
    only_b = len(b - a)
    neither = len(u - (a | b))
    n = len(u)

    discordant = only_a + only_b
    if discordant == 0:
        return McNemarResult(
            n=n, both_found=both, only_a=only_a, only_b=only_b, neither=neither,
            statistic=0.0, p_value=1.0, method="chi2_continuity",
        )

    if discordant >= 25:
        stat = ((abs(only_a - only_b) - 1) ** 2) / discordant
        p = _chi2_sf_df1(stat)
        method = "chi2_continuity"
    else:
        k = min(only_a, only_b)
        p = _binom_two_sided_pvalue(k, discordant)
        stat = float(abs(only_a - only_b))  # |b - c| reported as a diagnostic
        method = "binomial_exact"

    return McNemarResult(
        n=n, both_found=both, only_a=only_a, only_b=only_b, neither=neither,
        statistic=stat, p_value=p, method=method,
    )


def unique_vs_shared(finding_sets: Dict[str, Iterable[str]]) -> Dict[str, Dict[str, int]]:
    """Per-tool summary: unique findings, shared findings, total.

    Useful for the Venn-style visualization on the benchmark page.
    """
    materialized = {t: set(fs) for t, fs in finding_sets.items()}
    universe = set().union(*materialized.values()) if materialized else set()
    out: Dict[str, Dict[str, int]] = {}
    for tool, items in materialized.items():
        others = set().union(*(v for k, v in materialized.items() if k != tool))
        unique = items - others
        shared = items & others
        out[tool] = {
            "total": len(items),
            "unique": len(unique),
            "shared": len(shared),
            "covered_fraction": (len(items) / len(universe)) if universe else 0.0,
        }
    return out
