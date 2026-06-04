"""Per-stage metrics instrumentation for the 7-stage recon pipeline.

This module is additive — the existing pipeline continues to work without
any changes. When the pipeline emits a :class:`PipelineMetricsCollector`
alongside its results, each stage gets scored against the ground truth and
persisted into ``pipeline_stage_metrics``.
"""

from .metrics import (
    StageId,
    StageMetrics,
    PipelineRunMetrics,
    score_stage,
    score_pipeline_run,
)
from .collector import PipelineMetricsCollector

__all__ = [
    "StageId",
    "StageMetrics",
    "PipelineRunMetrics",
    "score_stage",
    "score_pipeline_run",
    "PipelineMetricsCollector",
]
