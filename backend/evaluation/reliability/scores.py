"""Aggregate reliability reports into the three headline scores."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Sequence

from .failure_injection import FailureMode, RunInjectionReport
from .reproducibility import ReproducibilityReport


@dataclass
class ReliabilityScores:
    reproducibility_score: float
    timeout_recovery_rate: float
    rate_limit_handling_score: float
    n_targets: int
    n_injection_runs: int

    def as_dict(self) -> dict:
        return asdict(self)


def aggregate_scores(
    reproducibility_reports: Sequence[ReproducibilityReport],
    injection_reports: Sequence[RunInjectionReport],
) -> ReliabilityScores:
    """Combine per-target reports into the three headline metrics."""
    if reproducibility_reports:
        reproducibility = sum(r.reproducibility_score for r in reproducibility_reports) / len(
            reproducibility_reports
        )
    else:
        reproducibility = 0.0

    timeout_triggered = 0
    timeout_recovered = 0
    rate_triggered = 0
    rate_recovered = 0
    for run in injection_reports:
        for mr in run.mode_results:
            if mr.mode in (FailureMode.DNS_TIMEOUT, FailureMode.HTTP_TIMEOUT):
                timeout_triggered += mr.injections_triggered
                timeout_recovered += mr.recovered
            elif mr.mode == FailureMode.RATE_LIMIT_429:
                rate_triggered += mr.injections_triggered
                rate_recovered += mr.recovered

    timeout_rate = (timeout_recovered / timeout_triggered) if timeout_triggered else 1.0
    rate_rate = (rate_recovered / rate_triggered) if rate_triggered else 1.0

    return ReliabilityScores(
        reproducibility_score=reproducibility,
        timeout_recovery_rate=timeout_rate,
        rate_limit_handling_score=rate_rate,
        n_targets=len(reproducibility_reports),
        n_injection_runs=len(injection_reports),
    )
