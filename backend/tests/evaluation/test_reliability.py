"""Unit tests for the reliability / reproducibility / failure-injection module."""

from __future__ import annotations

import asyncio

import pytest

from evaluation.reliability import (
    FailureInjector,
    InjectionPlan,
    aggregate_scores,
    compute_reproducibility,
    run_target_n_times,
    run_with_injection,
)
from evaluation.reliability.failure_injection import FailureMode


# ── Reproducibility ──────────────────────────────────────────────────────────

class TestReproducibility:
    @pytest.mark.asyncio
    async def test_perfectly_stable_run_scores_1_0(self) -> None:
        async def stable(_target: str) -> dict:
            return {
                "found_buckets": ["acme-logs", "acme-backup-2023"],
                "exposed_buckets": ["acme-logs"],
            }

        snaps = await run_target_n_times("acme.test", stable, n=3)
        report = compute_reproducibility("acme.test", snaps)
        assert report.reproducibility_score == 1.0
        assert report.exposed_reproducibility_score == 1.0
        assert report.crash_count == 0

    @pytest.mark.asyncio
    async def test_noisy_run_has_score_below_1(self) -> None:
        counter = {"n": 0}

        async def flaky(_target: str) -> dict:
            counter["n"] += 1
            if counter["n"] == 2:
                return {"found_buckets": ["acme-logs"], "exposed_buckets": []}
            return {
                "found_buckets": ["acme-logs", "acme-extra"],
                "exposed_buckets": [],
            }

        snaps = await run_target_n_times("acme.test", flaky, n=3)
        report = compute_reproducibility("acme.test", snaps)
        assert 0.0 < report.reproducibility_score < 1.0
        assert report.intersection_size == 1
        assert report.union_size == 2

    @pytest.mark.asyncio
    async def test_crash_is_recorded_and_does_not_kill_batch(self) -> None:
        counter = {"n": 0}

        async def crashy(_target: str) -> dict:
            counter["n"] += 1
            if counter["n"] == 1:
                raise RuntimeError("boom")
            return {"found_buckets": ["x"], "exposed_buckets": []}

        snaps = await run_target_n_times("x.test", crashy, n=3)
        report = compute_reproducibility("x.test", snaps)
        assert report.crash_count == 1
        # Remaining 2 runs returned identical sets → 1.0 on the survivors.
        assert report.reproducibility_score == 1.0

    @pytest.mark.asyncio
    async def test_empty_findings_across_runs_is_still_reproducible(self) -> None:
        async def empty(_t: str) -> dict:
            return {"found_buckets": [], "exposed_buckets": []}

        snaps = await run_target_n_times("nothing.test", empty, n=2)
        report = compute_reproducibility("nothing.test", snaps)
        assert report.reproducibility_score == 1.0


# ── Failure injection ────────────────────────────────────────────────────────

class TestFailureInjection:
    @pytest.mark.asyncio
    async def test_injector_fires_at_requested_rate(self) -> None:
        plan = InjectionPlan(
            dns_timeout_rate=1.0,
            http_timeout_rate=0.0,
            rate_limit_rate=0.0,
            shodan_error_rate=0.0,
            seed=1,
        )
        injector = FailureInjector(plan)

        async def real_dns(_name: str) -> str:
            return "1.2.3.4"

        wrapped = injector.wrap(real_dns, mode=FailureMode.DNS_TIMEOUT)

        with pytest.raises(asyncio.TimeoutError):
            await wrapped("acme.test")

        results = injector.results[FailureMode.DNS_TIMEOUT]
        assert results.attempts == 1
        assert results.injections_triggered == 1

    @pytest.mark.asyncio
    async def test_recovery_recording(self) -> None:
        plan = InjectionPlan(dns_timeout_rate=1.0, seed=0)
        injector = FailureInjector(plan)

        async def real(_x: str) -> str:
            return "ok"

        wrapped = injector.wrap(real, mode=FailureMode.DNS_TIMEOUT)
        try:
            await wrapped("a")
        except asyncio.TimeoutError:
            injector.record_caller_recovery(FailureMode.DNS_TIMEOUT, crashed=False)

        assert injector.results[FailureMode.DNS_TIMEOUT].recovered == 1
        assert injector.results[FailureMode.DNS_TIMEOUT].recovery_rate == 1.0

    @pytest.mark.asyncio
    async def test_run_with_injection_reports_pipeline_crash(self) -> None:
        plan = InjectionPlan(dns_timeout_rate=1.0, seed=0)

        async def pipeline(target: str, injector: FailureInjector) -> dict:
            async def real(_n: str) -> str:
                return "ok"
            wrapped = injector.wrap(real, mode=FailureMode.DNS_TIMEOUT)
            # Caller doesn't catch → pipeline crashes.
            await wrapped(target)
            return {}

        report = await run_with_injection("x", pipeline, plan)
        assert report.pipeline_crashed is True
        assert "injected" in (report.error or "")

    @pytest.mark.asyncio
    async def test_run_with_injection_reports_graceful_recovery(self) -> None:
        plan = InjectionPlan(dns_timeout_rate=1.0, seed=0)

        async def pipeline(target: str, injector: FailureInjector) -> dict:
            async def real(_n: str) -> str:
                return "ok"
            wrapped = injector.wrap(real, mode=FailureMode.DNS_TIMEOUT)
            for _ in range(5):
                try:
                    await wrapped(target)
                except asyncio.TimeoutError:
                    injector.record_caller_recovery(
                        FailureMode.DNS_TIMEOUT, crashed=False,
                    )
            return {}

        report = await run_with_injection("x", pipeline, plan)
        assert report.pipeline_crashed is False
        dns = next(r for r in report.mode_results if r.mode == FailureMode.DNS_TIMEOUT)
        assert dns.recovered == 5
        assert dns.recovery_rate == 1.0


# ── Aggregation ──────────────────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_aggregate_scores_combines_both_sources() -> None:
    # Reproducibility: one stable, one flaky.
    async def stable(_t: str) -> dict:
        return {"found_buckets": ["a"], "exposed_buckets": []}

    async def flaky(_t: str) -> dict:
        import random
        return {
            "found_buckets": ["a"] if random.Random().random() > 0.5 else ["a", "b"],
            "exposed_buckets": [],
        }

    snaps_a = await run_target_n_times("a.test", stable, n=3)
    snaps_b = await run_target_n_times("b.test", stable, n=3)
    rep_reports = [
        compute_reproducibility("a.test", snaps_a),
        compute_reproducibility("b.test", snaps_b),
    ]

    plan = InjectionPlan(dns_timeout_rate=1.0, rate_limit_rate=1.0, seed=0)

    async def pipe(t: str, inj: FailureInjector) -> dict:
        async def real(_: str) -> str:
            return "ok"
        for mode in (FailureMode.DNS_TIMEOUT, FailureMode.RATE_LIMIT_429):
            wrapped = inj.wrap(real, mode=mode)
            try:
                await wrapped(t)
            except Exception:  # noqa: BLE001
                inj.record_caller_recovery(mode, crashed=False)
        return {}

    inj_reports = [await run_with_injection("c.test", pipe, plan)]

    scores = aggregate_scores(rep_reports, inj_reports)
    assert scores.reproducibility_score == 1.0
    assert scores.timeout_recovery_rate == 1.0
    assert scores.rate_limit_handling_score == 1.0
    assert scores.n_targets == 2
    assert scores.n_injection_runs == 1
