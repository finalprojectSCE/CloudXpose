"""Unit tests for baseline adapters.

No external binaries are required — parsers are tested directly on captured
sample outputs, and the orchestrator is tested with a mocked adapter.
"""

from __future__ import annotations

from typing import List

import pytest

from evaluation.baselines.base import BaselineAdapter, BaselineFinding, ToolStatus
from evaluation.baselines.cloudbrute import CloudBruteAdapter
from evaluation.baselines.report import to_csv, to_markdown
from evaluation.baselines.runner import BenchmarkReport, ToolBenchmark, run_benchmark
from evaluation.baselines.s3scanner import S3ScannerAdapter


class TestS3ScannerParser:
    def test_parses_exposed_and_forbidden(self) -> None:
        stdout = (
            "open-bucket | bucket_exists | AuthUsers: [], AllUsers: [READ]\n"
            "closed-bucket | bucket_exists | AuthUsers: [], AllUsers: []\n"
            "ghost | bucket_not_exist\n"
        )
        adapter = S3ScannerAdapter()
        findings = adapter._parse_text(stdout)
        names = {f.bucket_name: f.status for f in findings}
        assert names == {
            "open-bucket": ToolStatus.EXPOSED,
            "closed-bucket": ToolStatus.FORBIDDEN,
            "ghost": ToolStatus.NOT_FOUND,
        }

    def test_ignores_garbage_lines(self) -> None:
        stdout = "not a valid line\nx | bucket_exists | AuthUsers: [], AllUsers: [READ]\n\n"
        findings = S3ScannerAdapter()._parse_text(stdout)
        assert len(findings) == 1
        assert findings[0].bucket_name == "x"


class TestCloudBruteParser:
    def test_matches_positive_output(self) -> None:
        stdout = (
            "[+] https://acme-corp-prod.s3.amazonaws.com (200)\n"
            "[+] https://acme-corp-dev.s3.amazonaws.com (403)\n"
            "[-] https://nothing.s3.amazonaws.com\n"
        )
        findings = CloudBruteAdapter()._parse_output(stdout)
        assert {f.bucket_name for f in findings} == {"acme-corp-prod", "acme-corp-dev"}
        by_name = {f.bucket_name: f for f in findings}
        assert by_name["acme-corp-prod"].status == ToolStatus.EXPOSED
        assert by_name["acme-corp-dev"].status == ToolStatus.FORBIDDEN

    def test_dedup(self) -> None:
        stdout = (
            "[+] https://x.s3.amazonaws.com (200)\n"
            "[+] https://x.s3.amazonaws.com (200)\n"
        )
        findings = CloudBruteAdapter()._parse_output(stdout)
        assert len(findings) == 1


# ── Orchestrator ─────────────────────────────────────────────────────────────

class _FakeAdapter(BaselineAdapter):
    tool_name = "fake-good"
    binary_name = None
    _findings_to_return: List[BaselineFinding] = []

    async def _run(self, target: str, candidates: List[str]) -> List[BaselineFinding]:
        return list(self._findings_to_return)


class _EmptyAdapter(BaselineAdapter):
    tool_name = "fake-empty"
    binary_name = None

    async def _run(self, target: str, candidates: List[str]) -> List[BaselineFinding]:
        return []


@pytest.mark.asyncio
async def test_run_benchmark_aggregates_per_tool_classification() -> None:
    gt = [
        {"bucket_name": "acme-prod", "expected_state": "EXPOSED", "belongs_to_org": True},
        {"bucket_name": "acme-ghost", "expected_state": "NOT_FOUND", "belongs_to_org": True},
    ]
    _FakeAdapter._findings_to_return = [
        BaselineFinding(bucket_name="acme-prod", status=ToolStatus.EXPOSED, found_by="fake-good")
    ]

    report = await run_benchmark(
        ground_truth=gt,
        targets=["acme-corp.eval"],
        candidates_by_target={"acme-corp.eval": ["acme-prod", "acme-ghost"]},
        adapter_classes=[_FakeAdapter, _EmptyAdapter],
    )
    assert {t.tool_name for t in report.per_tool} == {"fake-good", "fake-empty"}
    good = next(t for t in report.per_tool if t.tool_name == "fake-good")
    empty = next(t for t in report.per_tool if t.tool_name == "fake-empty")
    assert good.classification["confusion"]["tp"] == 1
    assert empty.classification["confusion"]["tp"] == 0
    assert empty.classification["confusion"]["fn"] == 1


# ── Report serialization ─────────────────────────────────────────────────────

def test_to_csv_contains_headers_and_one_row_per_tool() -> None:
    report = BenchmarkReport(
        targets=["acme.eval"],
        per_tool=[
            ToolBenchmark(
                tool_name="ours",
                runtime_seconds=3.21,
                findings_count=5,
                binary_available=True,
                classification={
                    "confusion": {"tp": 4, "fp": 1, "tn": 10, "fn": 0},
                    "precision": {"value": 0.8, "ci_low": 0.5, "ci_high": 0.95},
                    "recall": {"value": 1.0, "ci_low": 0.6, "ci_high": 1.0},
                    "f1": {"value": 0.888, "ci_low": 0.5, "ci_high": 0.97},
                },
                finding_names=["a", "b"],
            )
        ],
        jaccard={"ours": {"ours": 1.0}},
        unique_shared={"ours": {"total": 2, "unique": 2, "shared": 0, "covered_fraction": 1.0}},
    )
    csv_text = to_csv(report)
    assert "precision" in csv_text.splitlines()[0]
    assert "ours" in csv_text

    md = to_markdown(report)
    assert "Baseline Comparison Report" in md
    assert "Jaccard" in md
    assert "ours" in md
