"""Reliability, reproducibility, and failure-injection testing.

Answers three questions with numbers:

  1. **Reproducibility** — if we run the exact same target N times, how stable
     are the findings? Quantified as ``reproducibility_score`` = the fraction
     of buckets reported consistently across all runs.
  2. **Timeout recovery** — when injected DNS / HTTP timeouts fire, does the
     pipeline degrade gracefully? Quantified as ``timeout_recovery_rate`` =
     fraction of injected failures that did not crash the run.
  3. **Rate-limit handling** — when AWS/Shodan return 429, does the pipeline
     back off? Quantified as ``rate_limit_handling_score`` = fraction of
     injected 429s followed by a successful retry (not a crash).
"""

from .failure_injection import (
    FailureInjector,
    InjectionPlan,
    InjectionResult,
    run_with_injection,
)
from .reproducibility import (
    ReproducibilityReport,
    RunSnapshot,
    compute_reproducibility,
    run_target_n_times,
)
from .scores import ReliabilityScores, aggregate_scores

__all__ = [
    "FailureInjector",
    "InjectionPlan",
    "InjectionResult",
    "ReliabilityScores",
    "ReproducibilityReport",
    "RunSnapshot",
    "aggregate_scores",
    "compute_reproducibility",
    "run_target_n_times",
    "run_with_injection",
]
