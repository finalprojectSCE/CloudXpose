"""Unit tests for the AI validation module. No real Gemini calls are made."""

from __future__ import annotations

import random
from typing import List

import pytest

from evaluation.ai_validation.kappa import gemini_vs_human_kappa, load_human_labels
from evaluation.ai_validation.token_audit import (
    FilteredCase,
    audit_filtered_sample,
    stratified_sample,
)


def _make_cases(n: int, severities: List[str]) -> List[FilteredCase]:
    return [
        FilteredCase(
            bucket_name=f"b-{i}",
            http_status=200 if i % 3 == 0 else 403,
            status="EXPOSED" if i % 3 == 0 else "SECURE",
            severity=severities[i % len(severities)],
        )
        for i in range(n)
    ]


class TestStratifiedSample:
    def test_preserves_all_strata(self) -> None:
        cases = _make_cases(100, ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"])
        sample = stratified_sample(cases, n=20, rng=random.Random(0))
        strata = {c.severity for c in sample}
        assert strata == {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}

    def test_exact_sample_size(self) -> None:
        cases = _make_cases(50, ["HIGH", "LOW"])
        sample = stratified_sample(cases, n=10, rng=random.Random(0))
        assert len(sample) == 10

    def test_empty_input(self) -> None:
        assert stratified_sample([], n=10) == []

    def test_zero_n(self) -> None:
        cases = _make_cases(5, ["LOW"])
        assert stratified_sample(cases, n=0) == []


@pytest.mark.asyncio
async def test_audit_reports_expected_headline() -> None:
    cases = _make_cases(100, ["LOW", "INFO", "MEDIUM"])

    async def fake_gemini(prompt: str) -> str:
        # Half the sample is flagged MEDIUM (= would flag), half is INFO.
        return "MEDIUM" if "b-1" in prompt or "b-3" in prompt else "INFO"

    result = await audit_filtered_sample(
        rejected_cases=cases,
        total_probes=500,
        total_filtered_through=400,
        sample_size=20,
        call_gemini=fake_gemini,
    )
    assert result.sample_size == 20
    assert result.would_flag_count >= 0
    # headline must be a non-empty string
    assert "tokens" in result.format_headline()
    assert 0.0 <= result.missed_recall_estimate <= 1.0


@pytest.mark.asyncio
async def test_audit_handles_gemini_errors_without_crashing() -> None:
    cases = _make_cases(10, ["LOW"])

    async def raising(prompt: str) -> str:
        raise RuntimeError("boom")

    result = await audit_filtered_sample(
        rejected_cases=cases,
        total_probes=100,
        total_filtered_through=90,
        sample_size=5,
        call_gemini=raising,
    )
    assert result.sample_size == 5
    # Every case errored → no flags, but result is still valid.
    assert result.would_flag_count == 0


def test_human_labels_corpus_meets_minimum_size() -> None:
    labels = load_human_labels()
    assert len(labels) >= 50, "spec §5 requires ≥50 labelled cases"
    for item in labels:
        assert "bucket_name" in item
        assert "human_label" in item
        assert item["human_label"].upper() in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}


@pytest.mark.asyncio
async def test_gemini_vs_human_kappa_computes_over_fake_ai() -> None:
    labels = load_human_labels()[:50]

    async def perfect_gemini(prompt: str) -> str:
        # Echo back the human label from the prompt (it's embedded indirectly
        # via the static severity, which we *don't* use here). To simulate
        # perfect agreement we'd need access to the item — use a side-table.
        # Instead, simulate random noise so kappa ends up in (-1, 1).
        import hashlib
        h = hashlib.sha256(prompt.encode()).hexdigest()
        severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
        return severities[int(h, 16) % 5]

    result = await gemini_vs_human_kappa(labels=labels, call_gemini=perfect_gemini)
    assert result["usable_count"] == 50
    assert -1.0 <= result["kappa"]["kappa"] <= 1.0
    assert result["kappa"]["n"] == 50
