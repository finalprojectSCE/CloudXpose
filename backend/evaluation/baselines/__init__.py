"""Baseline-tool adapters and head-to-head comparison framework.

Each adapter inherits :class:`base.BaselineAdapter` and produces a unified
:class:`base.BaselineFinding` stream so every tool can be scored with the
same metrics pipeline.
"""

from .base import BaselineAdapter, BaselineFinding, BaselineRunResult, ToolStatus
from .ours import OursAdapter
from .s3scanner import S3ScannerAdapter
from .cloudbrute import CloudBruteAdapter
from .runner import ALL_ADAPTERS, run_benchmark

__all__ = [
    "BaselineAdapter",
    "BaselineFinding",
    "BaselineRunResult",
    "ToolStatus",
    "OursAdapter",
    "S3ScannerAdapter",
    "CloudBruteAdapter",
    "ALL_ADAPTERS",
    "run_benchmark",
]
