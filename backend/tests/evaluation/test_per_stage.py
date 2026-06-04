"""Unit tests for the per-stage metrics module."""

from __future__ import annotations

from datetime import datetime

import pytest

from evaluation.per_stage.collector import PipelineMetricsCollector
from evaluation.per_stage.integration import (
    aggregate_runs,
    extract_from_pipeline_scan,
)
from evaluation.per_stage.metrics import (
    StageMetrics,
    score_stage,
    score_stage_1_dns_enum,
    score_stage_4_fuzzing,
    score_stage_6_s3_probing,
    score_stage_7_ai_triage,
)


class TestScoringFunctions:
    def test_stage_1_discovery_rate(self) -> None:
        m = score_stage_1_dns_enum(
            found_subdomains=["a.ex", "b.ex", "rogue.ex"],
            known_subdomains=["a.ex", "b.ex", "c.ex"],
            runtime_ms=100.0,
        )
        assert m.tp == 2
        assert m.fp == 1
        assert m.fn == 1
        assert m.extra["discovery_rate"] == pytest.approx(2 / 3)

    def test_stage_4_hit_rate(self) -> None:
        m = score_stage_4_fuzzing(candidates_generated=1000, candidates_that_hit=50, runtime_ms=2000.0)
        assert m.extra["hit_rate"] == pytest.approx(0.05)
        assert m.tp == 50
        assert m.fp == 950

    def test_stage_6_signal_fraction(self) -> None:
        m = score_stage_6_s3_probing(
            probes=100,
            exposed_true=5, exposed_false=2,
            forbidden_true=15, forbidden_false=1,
            not_found_true=77,
            runtime_ms=10_000.0,
        )
        assert m.tp == 20
        assert m.fp == 3
        assert m.tn == 77
        assert m.extra["signal_fraction"] == pytest.approx(0.20)

    def test_stage_7_carries_token_savings(self) -> None:
        m = score_stage_7_ai_triage(
            triaged=200, triage_tp=18, triage_fp=2, triage_fn_from_ai_audit=3,
            tokens_saved_ratio=0.87, runtime_ms=450.0,
        )
        assert m.extra["tokens_saved_ratio"] == pytest.approx(0.87)

    def test_unknown_stage_id_raises(self) -> None:
        with pytest.raises(ValueError):
            score_stage(stage_id=42, runtime_ms=0.0)


class TestDerivedProperties:
    def test_precision_recall_defined_only_when_defined(self) -> None:
        m = StageMetrics(stage_id=6, stage_slug="s3_probing", runtime_ms=0.0)
        assert m.precision == 0.0
        assert m.recall == 0.0

    def test_precision_recall_values(self) -> None:
        m = StageMetrics(stage_id=6, stage_slug="s3_probing", runtime_ms=0.0, tp=8, fp=2, fn=1)
        assert m.precision == pytest.approx(0.8)
        assert m.recall == pytest.approx(8 / 9)


@pytest.mark.asyncio
async def test_collector_builds_run_without_persisting() -> None:
    mc = PipelineMetricsCollector(target="acme.eval", run_id="abc", persist=False)
    async with mc:
        with mc.stage(4) as s:
            s.record(candidates_generated=10, candidates_that_hit=3)
    run = mc.build_run()
    assert run.target == "acme.eval"
    assert run.run_id == "abc"
    assert len(run.stages) == 1
    assert run.stages[0].stage_id == 4


def test_extract_from_pipeline_scan_minimal() -> None:
    doc = {
        "domain": "acme.eval",
        "scanned_at": "2024-01-01T10:00:00Z",
        "execution_metrics": {"stage_1": 1.2, "stage_6": 5.0, "total_runtime": 12.0},
        "merged_subdomains": ["a.acme.eval", "b.acme.eval"],
        "bucket_candidates": ["acme-prod", "acme-dev", "acme-ghost"],
        "results": [
            {"name": "acme-prod", "status": "EXPOSED", "httpStatus": 200, "severity": "CRITICAL"},
            {"name": "acme-dev", "status": "SECURE", "httpStatus": 403, "severity": "LOW"},
            {"name": "acme-ghost", "status": "NOT_FOUND", "httpStatus": 404},
        ],
    }
    run = extract_from_pipeline_scan(doc)
    stages = {s.stage_id: s for s in run.stages}
    assert set(stages.keys()) == {1, 2, 3, 4, 5, 6, 7}
    assert stages[1].output_count == 2   # merged_subdomains size
    assert stages[6].extra["exposed_count"] == 1
    assert stages[6].extra["forbidden_count"] == 1
    assert stages[6].extra["not_found_count"] == 1
    assert stages[7].tp == 1  # only one CRITICAL/HIGH


def test_aggregate_runs() -> None:
    run1 = extract_from_pipeline_scan({
        "domain": "a", "scanned_at": "2024-01-01T00:00:00Z",
        "execution_metrics": {"stage_1": 1.0},
        "bucket_candidates": ["x"], "results": [],
    })
    run2 = extract_from_pipeline_scan({
        "domain": "b", "scanned_at": "2024-01-02T00:00:00Z",
        "execution_metrics": {"stage_1": 3.0},
        "bucket_candidates": ["y", "z"], "results": [],
    })
    agg = aggregate_runs([run1, run2])
    assert agg[1]["runs"] == 2
    assert agg[1]["avg_runtime_ms"] == pytest.approx(2000.0)  # avg of 1s and 3s in ms
