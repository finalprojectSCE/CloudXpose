"""Orchestrator: run every adapter against the same target list and score them.

Produces a head-to-head benchmark with Precision / Recall / F1 / runtime /
Jaccard overlap, per tool, using the same ground-truth set that powers the
classification metrics.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import asdict, dataclass, field
from typing import Dict, List, Optional, Sequence

from ..metrics import classification_report
from ..metrics.agreement import jaccard_matrix, unique_vs_shared
from .base import BaselineAdapter, BaselineRunResult
from .cloudbrute import CloudBruteAdapter
from .ours import OursAdapter
from .s3scanner import S3ScannerAdapter

logger = logging.getLogger(__name__)

ALL_ADAPTERS: List[type[BaselineAdapter]] = [
    OursAdapter,
    S3ScannerAdapter,
    CloudBruteAdapter,
]


@dataclass
class ToolBenchmark:
    tool_name: str
    runtime_seconds: float
    findings_count: int
    binary_available: bool
    error: Optional[str] = None
    classification: dict = field(default_factory=dict)
    finding_names: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return asdict(self)


@dataclass
class BenchmarkReport:
    targets: List[str]
    per_tool: List[ToolBenchmark]
    jaccard: Dict[str, Dict[str, float]]
    unique_shared: Dict[str, Dict[str, int]]

    def as_dict(self) -> dict:
        return {
            "targets": self.targets,
            "per_tool": [t.as_dict() for t in self.per_tool],
            "jaccard": self.jaccard,
            "unique_shared": self.unique_shared,
        }


def _flatten_findings(run_results: Sequence[BaselineRunResult]) -> List[dict]:
    """Convert per-run finding records into the dict format expected by
    :func:`classification_report`."""
    flat: List[dict] = []
    for r in run_results:
        for f in r.findings:
            flat.append({
                "bucket_name": f.bucket_name,
                "classified_state": f.status.value,
                "source_target": r.target,
            })
    return flat


async def run_benchmark(
    ground_truth: List[dict],
    targets: List[str],
    candidates_by_target: Dict[str, List[str]],
    adapter_classes: Optional[List[type[BaselineAdapter]]] = None,
    timeout_seconds: Optional[float] = None,
) -> BenchmarkReport:
    """Run every adapter on every target and produce a comparison report.

    Args:
        ground_truth: authoritative reference for scoring.
        targets: domains to feed to each tool.
        candidates_by_target: wordlist per target.
        adapter_classes: subset of adapters to run (defaults to all).
        timeout_seconds: override adapter default timeout.
    """
    adapter_classes = adapter_classes or ALL_ADAPTERS
    per_tool: List[ToolBenchmark] = []
    finding_sets: Dict[str, List[str]] = {}

    for cls in adapter_classes:
        adapter = cls(timeout_seconds=timeout_seconds) if timeout_seconds else cls()
        logger.info("▶ running adapter %s on %d targets", adapter.tool_name, len(targets))

        tasks = [
            adapter.run(target=t, candidates=candidates_by_target.get(t, []))
            for t in targets
        ]
        run_results: List[BaselineRunResult] = await asyncio.gather(*tasks)

        runtime = sum(r.total_runtime_seconds for r in run_results)
        all_findings = [f for r in run_results for f in r.findings]
        flat = _flatten_findings(run_results)
        report = classification_report(ground_truth, flat, per_variant=False)

        per_tool.append(ToolBenchmark(
            tool_name=adapter.tool_name,
            runtime_seconds=runtime,
            findings_count=len(all_findings),
            binary_available=all(r.binary_available for r in run_results),
            error=next((r.error for r in run_results if r.error), None),
            classification=report.as_dict(),
            finding_names=sorted({f.bucket_name for f in all_findings}),
        ))
        finding_sets[adapter.tool_name] = per_tool[-1].finding_names

    jaccard = jaccard_matrix(finding_sets)
    unique_shared = unique_vs_shared(finding_sets)

    return BenchmarkReport(
        targets=targets,
        per_tool=per_tool,
        jaccard=jaccard,
        unique_shared=unique_shared,
    )
