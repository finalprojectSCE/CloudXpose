"""Runtime collector used by the pipeline to emit per-stage metrics.

Example integration (drop into ``recon_pipeline.run``):

.. code-block:: python

    from evaluation.per_stage import PipelineMetricsCollector

    async def run(target: str, run_id: str):
        async with PipelineMetricsCollector(target, run_id) as mc:
            with mc.stage(1) as s:
                subs = await discover_subdomains(target)
                s.record(found_subdomains=subs, known_subdomains=ground_truth_subs)
            ...
"""

from __future__ import annotations

import logging
import time
import uuid
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional

from .metrics import PipelineRunMetrics, StageId, StageMetrics, score_stage

logger = logging.getLogger(__name__)


class _StageContext:
    """Returned by :meth:`PipelineMetricsCollector.stage` — caller calls
    :meth:`record` with the stage-specific kwargs.
    """

    def __init__(self, stage_id: int) -> None:
        self.stage_id = stage_id
        self._started = time.perf_counter()
        self._payload: Optional[Dict[str, Any]] = None
        self._runtime_ms: Optional[float] = None

    def record(self, **kwargs: Any) -> None:
        """Provide the kwargs expected by this stage's scoring function."""
        self._payload = kwargs

    def finalize(self) -> StageMetrics:
        self._runtime_ms = (time.perf_counter() - self._started) * 1000.0
        payload = dict(self._payload or {})
        payload.setdefault("runtime_ms", self._runtime_ms)
        payload["stage_id"] = self.stage_id
        return score_stage(**payload)


class PipelineMetricsCollector:
    """Context manager that accumulates per-stage metrics for one pipeline run.

    Usage:
        async with PipelineMetricsCollector(target, run_id) as mc:
            with mc.stage(1) as s:
                s.record(found_subdomains=..., known_subdomains=...)

    On ``__aexit__`` the collector writes the run to MongoDB (collection
    ``pipeline_stage_metrics``) unless ``persist=False`` was passed.
    """

    COLLECTION = "pipeline_stage_metrics"

    def __init__(
        self,
        target: str,
        run_id: Optional[str] = None,
        *,
        persist: bool = True,
        ground_truth_dataset: Optional[str] = None,
    ) -> None:
        self.target = target
        self.run_id = run_id or str(uuid.uuid4())
        self.persist = persist
        self.ground_truth_dataset = ground_truth_dataset
        self.started_at = datetime.utcnow()
        self._stages: List[_StageContext] = []

    @contextmanager
    def stage(self, stage_id: int) -> Iterator[_StageContext]:
        ctx = _StageContext(stage_id=int(stage_id))
        self._stages.append(ctx)
        try:
            yield ctx
        except Exception:
            # Keep the partial payload so we can still track runtime;
            # stage-specific scorers may raise if payload is incomplete.
            logger.exception("Stage %s raised during execution", stage_id)
            raise

    def build_run(self) -> PipelineRunMetrics:
        stages: List[StageMetrics] = []
        for ctx in self._stages:
            try:
                stages.append(ctx.finalize())
            except Exception as exc:  # noqa: BLE001
                logger.warning("Stage %s skipped (no payload or scoring failed): %s", ctx.stage_id, exc)
        total_ms = sum(s.runtime_ms for s in stages)
        return PipelineRunMetrics(
            target=self.target,
            run_id=self.run_id,
            started_at=self.started_at,
            finished_at=datetime.utcnow(),
            total_runtime_ms=total_ms,
            stages=stages,
            ground_truth_dataset=self.ground_truth_dataset,
        )

    async def persist_run(self, run: PipelineRunMetrics) -> Optional[str]:
        if not self.persist:
            return None
        try:
            from src.database import save_scan_result
            return await save_scan_result(self.COLLECTION, run.as_dict())
        except Exception as exc:  # noqa: BLE001
            logger.error("Failed to persist pipeline metrics: %s", exc)
            return None

    async def __aenter__(self) -> "PipelineMetricsCollector":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        run = self.build_run()
        await self.persist_run(run)

    # Sync fallback for callers that aren't async
    def __enter__(self) -> "PipelineMetricsCollector":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.build_run()  # compute; don't persist synchronously
