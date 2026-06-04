"""Controlled failure injection for the recon pipeline.

We can't faithfully measure how a pipeline handles adversity unless we
inject it. Three failure modes we care about:

  * ``dns_timeout``    — DNS resolution stalls past its deadline.
  * ``http_timeout``   — bucket probe connection hangs.
  * ``rate_limit_429`` — AWS/Shodan returns HTTP 429.

Each injection is a *probability per call*. A successful injection is one
where the pipeline either (a) caught the error and kept going, or
(b) completed the overall run without crashing. A failed injection is one
that propagated into an uncaught exception terminating the run.
"""

from __future__ import annotations

import asyncio
import logging
import random
from dataclasses import dataclass, field
from enum import Enum
from typing import Awaitable, Callable, Dict, List, Optional

logger = logging.getLogger(__name__)


class FailureMode(str, Enum):
    DNS_TIMEOUT = "dns_timeout"
    HTTP_TIMEOUT = "http_timeout"
    RATE_LIMIT_429 = "rate_limit_429"
    SHODAN_ERROR = "shodan_error"


@dataclass
class InjectionPlan:
    """How aggressively to inject each failure mode."""

    dns_timeout_rate: float = 0.1
    http_timeout_rate: float = 0.1
    rate_limit_rate: float = 0.05
    shodan_error_rate: float = 0.2
    seed: Optional[int] = 42

    def rate_for(self, mode: FailureMode) -> float:
        return {
            FailureMode.DNS_TIMEOUT: self.dns_timeout_rate,
            FailureMode.HTTP_TIMEOUT: self.http_timeout_rate,
            FailureMode.RATE_LIMIT_429: self.rate_limit_rate,
            FailureMode.SHODAN_ERROR: self.shodan_error_rate,
        }[mode]


@dataclass
class InjectionResult:
    mode: FailureMode
    attempts: int = 0
    injections_triggered: int = 0
    recovered: int = 0
    crashed: int = 0

    @property
    def recovery_rate(self) -> float:
        if self.injections_triggered == 0:
            return 1.0
        return self.recovered / self.injections_triggered

    def as_dict(self) -> dict:
        return {
            "mode": self.mode.value,
            "attempts": self.attempts,
            "injections_triggered": self.injections_triggered,
            "recovered": self.recovered,
            "crashed": self.crashed,
            "recovery_rate": self.recovery_rate,
        }


class FailureInjector:
    """Deterministic fault injector usable as a decorator.

    Usage::

        injector = FailureInjector(InjectionPlan())
        wrapped = injector.wrap(real_dns_resolver, mode=FailureMode.DNS_TIMEOUT)
        await wrapped("example.com")   # may raise asyncio.TimeoutError
        report = injector.results      # → Dict[FailureMode, InjectionResult]
    """

    def __init__(self, plan: InjectionPlan) -> None:
        self.plan = plan
        self._rng = random.Random(plan.seed)
        self.results: Dict[FailureMode, InjectionResult] = {
            mode: InjectionResult(mode=mode) for mode in FailureMode
        }

    def _should_fire(self, mode: FailureMode) -> bool:
        return self._rng.random() < self.plan.rate_for(mode)

    def wrap(
        self,
        fn: Callable[..., Awaitable],
        *,
        mode: FailureMode,
        exception_factory: Optional[Callable[[], BaseException]] = None,
    ) -> Callable[..., Awaitable]:
        """Return a coroutine that may raise ``exception_factory()`` on each call."""

        def default_exc() -> BaseException:
            if mode in (FailureMode.DNS_TIMEOUT, FailureMode.HTTP_TIMEOUT):
                return asyncio.TimeoutError(f"injected {mode.value}")
            if mode == FailureMode.RATE_LIMIT_429:
                return RuntimeError("HTTP 429 Too Many Requests (injected)")
            return RuntimeError(f"injected {mode.value}")

        factory = exception_factory or default_exc
        result = self.results[mode]

        async def wrapped(*args, **kwargs):
            result.attempts += 1
            if self._should_fire(mode):
                result.injections_triggered += 1
                raise factory()
            return await fn(*args, **kwargs)

        return wrapped

    def record_caller_recovery(self, mode: FailureMode, *, crashed: bool) -> None:
        """Called by the test harness once a wrapped call returns control.

        The injector cannot itself know whether the caller caught the
        exception — the caller must report back.
        """
        r = self.results[mode]
        if crashed:
            r.crashed += 1
        else:
            r.recovered += 1


@dataclass
class RunInjectionReport:
    target: str
    pipeline_crashed: bool
    error: str | None = None
    mode_results: List[InjectionResult] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "target": self.target,
            "pipeline_crashed": self.pipeline_crashed,
            "error": self.error,
            "mode_results": [r.as_dict() for r in self.mode_results],
        }


async def run_with_injection(
    target: str,
    run_fn: Callable[[str, FailureInjector], Awaitable[Dict]],
    plan: InjectionPlan,
) -> RunInjectionReport:
    """Invoke ``run_fn(target, injector)``; caller wires the injector in.

    The caller's ``run_fn`` is expected to swallow individual injected
    exceptions (that's the whole point of the test) and only re-raise
    on unrecoverable errors.
    """
    injector = FailureInjector(plan)
    crashed = False
    err: str | None = None
    try:
        await run_fn(target, injector)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Pipeline under injection crashed on %s: %s", target, exc)
        crashed = True
        err = repr(exc)

    return RunInjectionReport(
        target=target,
        pipeline_crashed=crashed,
        error=err,
        mode_results=list(injector.results.values()),
    )
