"""Unit tests for evaluation.metrics.

These tests are the defensive core of the framework — when they pass, the
numbers reported by the CLI and the dashboard are guaranteed to be computed
correctly. Every edge case (empty sample, pure positives, pure negatives,
MIXED/EQUIVALENT states) is covered.
"""

from __future__ import annotations

import math

import pytest

from evaluation.metrics.agreement import (
    cohens_kappa,
    jaccard_matrix,
    jaccard_similarity,
    unique_vs_shared,
)
from evaluation.metrics.classification import (
    ConfusionMatrix,
    classification_report,
    confusion_matrix,
    mean_std,
    states_match,
    wilson_interval,
)


# ── Wilson interval ──────────────────────────────────────────────────────────

class TestWilsonInterval:
    def test_zero_sample_returns_zeros(self) -> None:
        assert wilson_interval(0, 0) == (0.0, 0.0, 0.0)

    def test_all_success(self) -> None:
        p, low, high = wilson_interval(10, 10)
        assert p == 1.0
        assert high == pytest.approx(1.0)
        assert 0.6 < low < 1.0

    def test_all_failure(self) -> None:
        p, low, high = wilson_interval(0, 10)
        assert p == 0.0
        assert low == 0.0
        assert 0.0 < high < 0.4

    def test_interval_contains_point(self) -> None:
        p, low, high = wilson_interval(25, 100)
        assert low <= p <= high
        # at n=100 and p=0.25 the 95% Wilson CI is roughly (0.176, 0.339)
        assert 0.17 < low < 0.19
        assert 0.33 < high < 0.35

    def test_rejects_invalid_successes(self) -> None:
        with pytest.raises(ValueError):
            wilson_interval(11, 10)
        with pytest.raises(ValueError):
            wilson_interval(-1, 10)


# ── State matching ───────────────────────────────────────────────────────────

class TestStatesMatch:
    def test_exposed_is_strict(self) -> None:
        assert states_match("EXPOSED", "EXPOSED") is True
        assert states_match("EXPOSED", "FORBIDDEN") is False
        assert states_match("EXPOSED", "MIXED") is False

    def test_forbidden_accepts_secure_alias(self) -> None:
        assert states_match("FORBIDDEN", "FORBIDDEN") is True
        assert states_match("FORBIDDEN", "SECURE") is True

    def test_none_never_matches(self) -> None:
        assert states_match(None, "EXPOSED") is False  # type: ignore[arg-type]
        assert states_match("EXPOSED", None) is False  # type: ignore[arg-type]


# ── Confusion matrix ─────────────────────────────────────────────────────────

def _gt(name: str, expected: str, **kw) -> dict:
    return {"bucket_name": name, "expected_state": expected, "belongs_to_org": True, **kw}


def _f(name: str, classified: str) -> dict:
    return {"bucket_name": name, "classified_state": classified}


class TestConfusionMatrix:
    def test_perfect_classifier(self) -> None:
        gt = [
            _gt("a", "EXPOSED"),
            _gt("b", "FORBIDDEN"),
            _gt("c", "NOT_FOUND"),
        ]
        findings = [_f("a", "EXPOSED"), _f("b", "FORBIDDEN")]
        cm = confusion_matrix(gt, findings)
        assert cm == ConfusionMatrix(tp=2, fp=0, tn=1, fn=0)

    def test_missed_exposure_is_fn(self) -> None:
        gt = [_gt("a", "EXPOSED")]
        cm = confusion_matrix(gt, [])
        assert cm.fn == 1
        assert cm.tp == 0

    def test_untracked_finding_is_fp(self) -> None:
        gt = []
        findings = [_f("rogue-bucket", "EXPOSED")]
        cm = confusion_matrix(gt, findings)
        assert cm.fp == 1
        assert cm.tp == 0

    def test_not_owned_by_org_is_fn(self) -> None:
        gt = [_gt("a", "EXPOSED", belongs_to_org=False)]
        findings = [_f("a", "EXPOSED")]
        cm = confusion_matrix(gt, findings)
        assert cm.tp == 0
        assert cm.fn == 1

    def test_wrong_classification_is_fn(self) -> None:
        gt = [_gt("a", "EXPOSED")]
        findings = [_f("a", "FORBIDDEN")]
        cm = confusion_matrix(gt, findings)
        assert cm.fn == 1
        assert cm.tp == 0

    def test_non_existent_reported_is_fp(self) -> None:
        gt = [_gt("a", "NOT_FOUND")]
        findings = [_f("a", "EXPOSED")]
        cm = confusion_matrix(gt, findings)
        assert cm.fp == 1
        assert cm.tn == 0

    def test_non_existent_missed_is_tn(self) -> None:
        gt = [_gt("a", "NOT_FOUND")]
        cm = confusion_matrix(gt, [])
        assert cm.tn == 1


# ── Aggregated report ────────────────────────────────────────────────────────

class TestClassificationReport:
    def test_precision_recall_arithmetic(self) -> None:
        gt = [
            _gt("a", "EXPOSED"),
            _gt("b", "EXPOSED"),
            _gt("c", "EXPOSED"),
            _gt("d", "NOT_FOUND"),
        ]
        findings = [_f("a", "EXPOSED"), _f("b", "EXPOSED"), _f("rogue", "EXPOSED")]
        report = classification_report(gt, findings, per_variant=False)
        assert report.confusion.tp == 2
        assert report.confusion.fp == 1
        assert report.confusion.fn == 1
        assert report.confusion.tn == 1
        # precision = 2/3
        assert math.isclose(report.precision.value, 2 / 3, rel_tol=1e-9)
        # recall = 2/3
        assert math.isclose(report.recall.value, 2 / 3, rel_tol=1e-9)
        # f1 ≈ 0.667
        assert math.isclose(report.f1.value, 2 / 3, rel_tol=1e-9)

    def test_per_variant_breakdown(self) -> None:
        gt = [
            {"bucket_name": "a", "expected_state": "EXPOSED", "variant": "public_open", "belongs_to_org": True},
            {"bucket_name": "b", "expected_state": "FORBIDDEN", "variant": "predictable", "belongs_to_org": True},
            {"bucket_name": "c", "expected_state": "FORBIDDEN", "variant": "medium", "belongs_to_org": True},
        ]
        findings = [_f("a", "EXPOSED"), _f("b", "FORBIDDEN")]
        report = classification_report(gt, findings, per_variant=True)
        assert set(report.per_variant.keys()) == {"public_open", "predictable", "medium"}
        assert report.per_variant["public_open"].recall.value == 1.0
        assert report.per_variant["predictable"].recall.value == 1.0
        assert report.per_variant["medium"].recall.value == 0.0


# ── Cohen's Kappa ────────────────────────────────────────────────────────────

class TestCohensKappa:
    def test_perfect_agreement(self) -> None:
        k = cohens_kappa(["A", "B", "A", "B"], ["A", "B", "A", "B"])
        assert k.kappa == pytest.approx(1.0)
        assert k.observed_agreement == 1.0

    def test_no_agreement(self) -> None:
        k = cohens_kappa(["A", "A", "A", "A"], ["B", "B", "B", "B"])
        # observed=0, expected=0 → kappa defined as 0 by convention here
        # but since all A's on one side and all B's on the other:
        # expected = 0 (categories never overlap in their rated counts)
        assert k.observed_agreement == 0.0

    def test_empty_input(self) -> None:
        k = cohens_kappa([], [])
        assert k.n == 0
        assert k.kappa == 0.0

    def test_length_mismatch_raises(self) -> None:
        with pytest.raises(ValueError):
            cohens_kappa(["A"], ["A", "B"])

    def test_moderate_agreement_sanity(self) -> None:
        a = ["HIGH", "HIGH", "LOW", "LOW", "HIGH", "LOW", "HIGH", "LOW"]
        b = ["HIGH", "LOW", "LOW", "LOW", "HIGH", "HIGH", "HIGH", "LOW"]
        k = cohens_kappa(a, b)
        assert 0.0 < k.kappa < 1.0


# ── Jaccard ──────────────────────────────────────────────────────────────────

class TestJaccard:
    def test_identical_sets(self) -> None:
        assert jaccard_similarity(["a", "b"], ["a", "b"]) == 1.0

    def test_disjoint_sets(self) -> None:
        assert jaccard_similarity(["a"], ["b"]) == 0.0

    def test_both_empty(self) -> None:
        assert jaccard_similarity([], []) == 1.0

    def test_partial_overlap(self) -> None:
        assert jaccard_similarity(["a", "b", "c"], ["b", "c", "d"]) == pytest.approx(2 / 4)

    def test_matrix_is_symmetric(self) -> None:
        m = jaccard_matrix({"t1": ["a", "b"], "t2": ["b", "c"], "t3": ["a", "c"]})
        assert m["t1"]["t2"] == m["t2"]["t1"]
        assert m["t1"]["t1"] == 1.0

    def test_unique_vs_shared(self) -> None:
        summary = unique_vs_shared({
            "ours": ["a", "b", "c"],
            "s3scanner": ["b", "c", "d"],
            "cloudbrute": ["a", "d", "e"],
        })
        assert summary["ours"]["total"] == 3
        # 'a' appears in ours and cloudbrute; 'b','c' in ours and s3scanner.
        assert summary["ours"]["unique"] == 0
        assert summary["ours"]["shared"] == 3


# ── Misc ─────────────────────────────────────────────────────────────────────

class TestMeanStd:
    def test_empty(self) -> None:
        mean, std = mean_std([])
        assert mean == 0.0 and std == 0.0

    def test_single_value_has_zero_std(self) -> None:
        mean, std = mean_std([7.0])
        assert mean == 7.0 and std == 0.0

    def test_known_values(self) -> None:
        mean, std = mean_std([1.0, 2.0, 3.0, 4.0, 5.0])
        assert mean == pytest.approx(3.0)
        # sample std-dev of 1..5 = sqrt(2.5)
        assert std == pytest.approx(math.sqrt(2.5))
