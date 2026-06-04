"""Run the same target N times and measure finding stability.

We don't require bit-identical results — timestamps, ordering, and
non-determinism in third-party tools all preclude that. We require
*set-level* stability: the same buckets should be reported on every run.

``reproducibility_score`` = |intersection of findings across N runs|
                          / |union of findings across N runs|

This is Jaccard over the reported bucket set. 1.0 = perfectly stable;
0.5 = only half of findings appear in every run.
"""

from __future__ import annotations

import asyncio
import logging
import statistics
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Sequence, Set

logger = logging.getLogger(__name__)


@dataclass
class RunSnapshot:
    """One run against a single target."""

    run_index: int
    target: str
    runtime_seconds: float
    found_buckets: Set[str] = field(default_factory=set)
    exposed_buckets: Set[str] = field(default_factory=set)
    crashed: bool = False
    error: str | None = None
    # Per-run counts of silent data-loss events (e.g. 2s-timeout on
    # Wayback/crt.sh). Populated by snapshot_silent_failures() after
    # the run. Empty when the pipeline is happy.
    silent_failures: Dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "run_index": self.run_index,
            "target": self.target,
            "runtime_seconds": self.runtime_seconds,
            "found_buckets": sorted(self.found_buckets),
            "exposed_buckets": sorted(self.exposed_buckets),
            "crashed": self.crashed,
            "error": self.error,
            "silent_failures": dict(self.silent_failures),
        }


@dataclass
class ReproducibilityReport:
    target: str
    n_runs: int
    reproducibility_score: float
    exposed_reproducibility_score: float
    runtime_mean_seconds: float
    runtime_stdev_seconds: float
    runtime_coefficient_of_variation: float
    crash_count: int
    intersection_size: int
    union_size: int
    silent_failure_totals: Dict[str, int] = field(default_factory=dict)
    runs: List[RunSnapshot] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "target": self.target,
            "n_runs": self.n_runs,
            "reproducibility_score": self.reproducibility_score,
            "exposed_reproducibility_score": self.exposed_reproducibility_score,
            "runtime_mean_seconds": self.runtime_mean_seconds,
            "runtime_stdev_seconds": self.runtime_stdev_seconds,
            "runtime_coefficient_of_variation": self.runtime_coefficient_of_variation,
            "crash_count": self.crash_count,
            "intersection_size": self.intersection_size,
            "union_size": self.union_size,
            "silent_failure_totals": dict(self.silent_failure_totals),
            "runs": [r.as_dict() for r in self.runs],
        }


RunFn = Callable[[str], Awaitable[Dict]]
"""Signature of a user-provided ``run one scan against one target`` function.

Must return a dict with keys:
  - ``found_buckets``: iterable[str]
  - ``exposed_buckets``: iterable[str]
"""


async def run_target_n_times(
    target: str,
    run_fn: RunFn,
    n: int = 5,
    *,
    delay_between_seconds: float = 0.0,
) -> List[RunSnapshot]:
    """Run ``run_fn`` against ``target`` ``n`` times sequentially.

    We intentionally serialise — parallel runs would mask cache-coherency
    and rate-limit behaviour that we explicitly want to measure.
    """
    try:
        from src.recon.recon_pipeline import snapshot_silent_failures
    except Exception:  # noqa: BLE001
        snapshot_silent_failures = lambda: {}  # noqa: E731

    # Drain any pre-existing counter state so it can't be misattributed to run 0.
    snapshot_silent_failures()

    snapshots: List[RunSnapshot] = []
    for i in range(n):
        start = time.perf_counter()
        snap = RunSnapshot(run_index=i, target=target, runtime_seconds=0.0)
        try:
            result = await run_fn(target)
            snap.found_buckets = set(result.get("found_buckets", []) or [])
            snap.exposed_buckets = set(result.get("exposed_buckets", []) or [])
        except Exception as exc:  # noqa: BLE001
            logger.warning("Run %d for %s crashed: %s", i, target, exc)
            snap.crashed = True
            snap.error = repr(exc)
        snap.runtime_seconds = time.perf_counter() - start
        snap.silent_failures = snapshot_silent_failures()
        snapshots.append(snap)
        if delay_between_seconds > 0 and i < n - 1:
            await asyncio.sleep(delay_between_seconds)
    return snapshots


def _jaccard(sets: Sequence[Set[str]]) -> tuple[float, int, int]:
    """Return ``(score, |intersection|, |union|)`` over ``sets``."""
    usable = [s for s in sets if s is not None]
    if not usable:
        return 1.0, 0, 0
    union: Set[str] = set().union(*usable)
    intersection: Set[str] = set(usable[0])
    for s in usable[1:]:
        intersection &= s
    if not union:
        return 1.0, 0, 0
    return len(intersection) / len(union), len(intersection), len(union)


def compute_reproducibility(
    target: str,
    snapshots: Sequence[RunSnapshot],
) -> ReproducibilityReport:
    """Aggregate raw snapshots into a reproducibility report."""
    non_crashed = [s for s in snapshots if not s.crashed]
    found_sets = [s.found_buckets for s in non_crashed]
    exposed_sets = [s.exposed_buckets for s in non_crashed]

    rep_score, inter_n, union_n = _jaccard(found_sets) if found_sets else (0.0, 0, 0)
    exposed_score, _, _ = _jaccard(exposed_sets) if exposed_sets else (0.0, 0, 0)

    runtimes = [s.runtime_seconds for s in non_crashed]
    mean = statistics.fmean(runtimes) if runtimes else 0.0
    stdev = statistics.pstdev(runtimes) if len(runtimes) >= 2 else 0.0
    cv = (stdev / mean) if mean > 0 else 0.0

    silent_totals: Dict[str, int] = {}
    for s in snapshots:
        for k, v in (s.silent_failures or {}).items():
            silent_totals[k] = silent_totals.get(k, 0) + int(v or 0)

    return ReproducibilityReport(
        target=target,
        n_runs=len(snapshots),
        reproducibility_score=rep_score,
        exposed_reproducibility_score=exposed_score,
        runtime_mean_seconds=mean,
        runtime_stdev_seconds=stdev,
        runtime_coefficient_of_variation=cv,
        crash_count=sum(1 for s in snapshots if s.crashed),
        intersection_size=inter_n,
        union_size=union_n,
        silent_failure_totals=silent_totals,
        runs=list(snapshots),
    )
